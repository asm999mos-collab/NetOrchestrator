"""Отмена каскадной калибровки.

Проверяется, что ``Calibrator.request_cancel()`` действительно останавливает
прогон: до первого шага, между шагами и внутри цикла перебора пресетов, и
что результат помечен флагом ``cancelled``.
"""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from core.calibrator import (
    STEP_CANCELLED,
    STEP_DPI,
    STEP_HOSTLIST,
    STEP_TUNNEL,
    Calibrator,
)
from core.profiles import ENGINE_BYEDPI, ENGINE_ZAPRET, ProfileStore, ZAPRET_PRESETS
from core.settings import SettingsStore


class _FakeManager:
    """Менеджер без процессов: считает запуски и умеет притормаживать."""

    def __init__(self, settings: SettingsStore, store: ProfileStore, delay: float = 0.0) -> None:
        self._settings = settings
        self._store = store
        self._delay = delay
        self.starts = 0
        self._next_port = 10810
        self.stopped = False

    @property
    def settings(self):
        return self._settings.value

    def start(self, profiles) -> None:
        self.starts += 1
        if self._delay:
            time.sleep(self._delay)
        for profile in profiles:
            if profile.enabled and profile.active_engine == ENGINE_BYEDPI and profile.local_port is None:
                self._store.update(profile.id, local_port=self._next_port)
                self._next_port += 1

    def stop(self) -> None:
        self.stopped = True


class CalibratorCancelTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()
        self.manager = _FakeManager(self.settings, self.store)
        self.calibrator = Calibrator(self.store, self.manager)
        self.stages: list[str] = []
        self.profile = self.store.all()[0]
        self.store.set_enabled(self.profile.id, True)
        # Паузы инициализации драйвера в тестах не нужны.
        for name in ("ZAPRET_INIT_DELAY", "BYEDPI_INIT_DELAY"):
            patcher = mock.patch(f"core.calibrator.{name}", 0.0)
            patcher.start()
            self.addCleanup(patcher.stop)
        # Детерминизм: mixed-порт sing-box в тестах закрыт.
        patcher = mock.patch("core.calibrator.port_in_use", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _record(self, profile_id: str, text: str) -> None:
        self.stages.append(text)

    # ------------------------------------------------------------------
    def test_cancel_before_start_stops_immediately(self) -> None:
        self.calibrator.request_cancel()
        with mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.cancelled)
        self.assertFalse(result.success)
        self.assertEqual(result.message, STEP_CANCELLED)
        self.assertEqual(self.manager.starts, 0, "движки не должны запускаться")

    def test_is_cancelled_property(self) -> None:
        self.assertFalse(self.calibrator.is_cancelled)
        self.calibrator.request_cancel()
        self.assertTrue(self.calibrator.is_cancelled)

    def test_cancel_is_a_threading_event(self) -> None:
        self.assertIsInstance(self.calibrator.cancel, threading.Event)

    def test_new_run_requires_explicit_reset(self) -> None:
        """Отмена не «самоолечивается»: новый прогон стартует только после reset_cancel()."""
        self.calibrator.request_cancel()
        with mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)
        self.assertTrue(result.cancelled)

        # Без сброса флаг всё ещё активен — прогон снова отменяется.
        with mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)
        self.assertTrue(result.cancelled)

        # Явный сброс перед новым прогоном — и он проходит.
        self.calibrator.reset_cancel()
        with mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)
        self.assertFalse(result.cancelled)
        self.assertTrue(result.success)

    def test_cancel_during_preset_loop(self) -> None:
        """Отмена внутри Шага 2 обрывает перебор пресетов."""
        calls = {"n": 0}

        def slow_check(url, proxy_url=None, timeout=0.5):
            calls["n"] += 1
            # Отменяем на третьем пресете из четырёх zapret-пресетов.
            if calls["n"] == 3:
                self.calibrator.request_cancel()
            return False

        with mock.patch("core.calibrator.quick_check", side_effect=slow_check), \
             mock.patch("core.calibrator.check_via_proxy", return_value=False):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.cancelled)
        self.assertFalse(result.success)
        # Не все пресеты были перебраны — цикл прервался.
        self.assertLess(calls["n"], len(ZAPRET_PRESETS) + 5)
        self.assertNotIn(STEP_TUNNEL, self.stages, "Шаг 3 уже не запускается")

    def test_cancel_between_steps(self) -> None:
        """Отмена после Шага 1 не даёт начать Шаг 2."""
        def cancel_after_step1(_self, profile, report):
            report(profile.id, STEP_HOSTLIST)
            self.calibrator.request_cancel()
            return self.calibrator._cancelled(profile.id)

        # Этап 4Б-2: быстрая проверка контрольных URL отключена — тестируем каскад.
        with mock.patch("core.calibrator.select_probe_urls", return_value=[]), \
             mock.patch.object(
                 Calibrator, "_step1_hostlist", side_effect=cancel_after_step1, autospec=True
             ):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.cancelled)
        self.assertNotIn(STEP_DPI, self.stages)

    def test_cancel_stops_apply_and_check(self) -> None:
        """После отмены _apply_and_check не дёргает менеджер."""
        self.calibrator.request_cancel()
        with mock.patch("core.calibrator.quick_check", return_value=True) as check:
            self.calibrator._apply_and_check(self.profile.id, timeout=0.1)
        check.assert_not_called()
        self.assertEqual(self.manager.starts, 0)

    def test_cancel_from_another_thread(self) -> None:
        """Отмена из другого потока (закрытие окна) доходит до прогона."""
        release = threading.Event()

        def blocking_check(url, proxy_url=None, timeout=0.5):
            release.wait(timeout=2.0)
            return False

        outcome: dict = {}

        def run() -> None:
            with mock.patch("core.calibrator.quick_check", side_effect=blocking_check), \
                 mock.patch("core.calibrator.check_via_proxy", return_value=False):
                outcome["result"] = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        time.sleep(0.05)
        self.calibrator.request_cancel()
        release.set()
        thread.join(timeout=5.0)

        self.assertIn("result", outcome)
        self.assertTrue(outcome["result"].cancelled)

    def test_successful_run_is_not_marked_cancelled(self) -> None:
        # Этап 4Б-2: быстрая проверка контрольных URL отключена — тестируем каскад.
        with mock.patch("core.calibrator.select_probe_urls", return_value=[]), \
             mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertFalse(result.cancelled)
        self.assertTrue(result.success)
        self.assertEqual(result.engine, ENGINE_ZAPRET)
        self.assertEqual(self.stages[0], STEP_HOSTLIST)


if __name__ == "__main__":
    unittest.main()