"""Watchdog: проверяет только включённые профили и перекалибровывает после двух провалов."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from core.profiles import ENGINE_BYEDPI, ENGINE_SINGBOX, ENGINE_ZAPRET, ProfileStore
from core.settings import SettingsStore
from core.watchdog import DEFAULT_INTERVAL, DEFAULT_THRESHOLD, DEFAULT_TIMEOUT, Watchdog


class WatchdogTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

        self.recalibrated: list[str] = []
        self.messages: list[str] = []
        self.busy: set[str] = set()

        self.watchdog = Watchdog(
            self.store,
            self.settings,
            interval=0.05,
            on_recalibrate=self.recalibrated.append,
            on_message=self.messages.append,
            is_busy=lambda profile_id: profile_id in self.busy,
        )

    def tearDown(self) -> None:
        self.watchdog.stop()
        self._tmp.cleanup()

    def _by_name(self, name: str):
        return next(p for p in self.store.all() if p.name == name)

    # ------------------------------------------------------------------
    # Только активные профили
    # ------------------------------------------------------------------
    def test_disabled_profiles_are_not_checked(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        telegram = self._by_name("Telegram")
        self.store.set_enabled(youtube.id, True)
        # Telegram остаётся выключенным.

        with mock.patch("core.watchdog.quick_check", return_value=True) as check:
            report = self.watchdog.check_once()

        self.assertEqual(report.checked, [youtube.id])
        self.assertNotIn(telegram.id, report.checked)
        self.assertEqual(check.call_count, 1)

    def test_all_disabled_means_no_checks(self) -> None:
        with mock.patch("core.watchdog.quick_check", return_value=True) as check:
            report = self.watchdog.check_once()

        self.assertEqual(report.checked, [])
        check.assert_not_called()

    def test_disabled_profile_resets_its_counter(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)

        with mock.patch("core.watchdog.quick_check", return_value=False):
            self.watchdog.check_once()
        self.assertEqual(self.watchdog.failure_count(youtube.id), 1)

        # Выключили карточку — счётчик обнуляется, провалов не копятся.
        self.store.set_enabled(youtube.id, False)
        with mock.patch("core.watchdog.quick_check", return_value=True):
            self.watchdog.check_once()
        self.assertEqual(self.watchdog.failure_count(youtube.id), 0)

    # ------------------------------------------------------------------
    # Порог и перекалибровка
    # ------------------------------------------------------------------
    def test_single_failure_does_not_recalibrate(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)

        with mock.patch("core.watchdog.quick_check", return_value=False):
            report = self.watchdog.check_once()

        self.assertEqual(report.failed, [youtube.id])
        self.assertEqual(report.recalibrate, [])
        self.assertEqual(self.recalibrated, [])

    def test_two_consecutive_failures_trigger_recalibration(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)

        with mock.patch("core.watchdog.quick_check", return_value=False):
            self.watchdog.check_once()
            report = self.watchdog.check_once()

        self.assertEqual(report.recalibrate, [youtube.id])
        self.assertEqual(self.recalibrated, [youtube.id])
        self.assertTrue(self.messages, "пользователь должен получить уведомление")
        # Счётчик сброшен — следующий цикл начнёт отсчёт заново.
        self.assertEqual(self.watchdog.failure_count(youtube.id), 0)

    def test_threshold_is_two_by_default(self) -> None:
        self.assertEqual(DEFAULT_THRESHOLD, 2)
        self.assertEqual(DEFAULT_INTERVAL, 150.0)
        self.assertEqual(DEFAULT_TIMEOUT, 2.0)

    def test_success_resets_counter(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)

        with mock.patch("core.watchdog.quick_check", side_effect=[False, True, False]):
            self.watchdog.check_once()
            self.watchdog.check_once()
            report = self.watchdog.check_once()

        self.assertEqual(report.recalibrate, [])
        self.assertEqual(self.recalibrated, [])

    def test_busy_profile_is_skipped(self) -> None:
        """Во время калибровки watchdog не мешает и не копит провалы."""
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)
        self.busy.add(youtube.id)

        with mock.patch("core.watchdog.quick_check", return_value=False) as check:
            report = self.watchdog.check_once()

        self.assertEqual(report.skipped, [youtube.id])
        check.assert_not_called()
        self.assertEqual(self.recalibrated, [])

    # ------------------------------------------------------------------
    # Выбор прокси для проверки
    # ------------------------------------------------------------------
    def test_byedpi_profile_uses_its_own_port(self) -> None:
        telegram = self._by_name("Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_BYEDPI, local_port=10815)
        url = Watchdog.proxy_url_for(telegram, self.settings.value)
        self.assertEqual(url, "socks5h://127.0.0.1:10815")

    def test_singbox_profile_uses_mixed_port(self) -> None:
        telegram = self._by_name("Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        url = Watchdog.proxy_url_for(telegram, self.settings.value)
        self.assertEqual(url, f"socks5h://127.0.0.1:{self.settings.value.mixed_port}")

    def test_zapret_profile_is_checked_directly(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.update(youtube.id, active_engine=ENGINE_ZAPRET)
        self.assertIsNone(Watchdog.proxy_url_for(youtube, self.settings.value))

    def test_check_uses_two_second_timeout(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)

        with mock.patch("core.watchdog.quick_check", return_value=True) as check:
            self.watchdog.check_once()

        self.assertEqual(check.call_args.kwargs.get("timeout"), DEFAULT_TIMEOUT)

    # ------------------------------------------------------------------
    # Жизненный цикл потока
    # ------------------------------------------------------------------
    def test_start_and_stop_thread(self) -> None:
        self.watchdog.start()
        thread = self.watchdog._thread
        self.assertIsNotNone(thread)
        self.assertTrue(thread.is_alive())

        self.watchdog.stop()
        thread.join(timeout=2.0)
        self.assertFalse(thread.is_alive())

    def test_start_is_idempotent(self) -> None:
        self.watchdog.start()
        first = self.watchdog._thread
        self.watchdog.start()
        self.assertIs(self.watchdog._thread, first)
        self.watchdog.stop()

    def test_background_thread_runs_check(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)

        called = threading.Event()
        with mock.patch("core.watchdog.quick_check", return_value=True) as check:
            # Интервал 0.05 с — поток успеет сделать проход.
            watchdog = Watchdog(self.store, self.settings, interval=0.05)
            watchdog.start()
            deadline = time.time() + 3.0
            while time.time() < deadline and not check.called:
                time.sleep(0.02)
            watchdog.stop()

        self.assertTrue(check.called, "фоновый поток должен выполнять проверки")


if __name__ == "__main__":
    unittest.main()