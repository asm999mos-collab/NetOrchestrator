"""Тесты каскадной калибровки и генерации конфига sing-box."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.calibrator import STEP_DPI, STEP_HOSTLIST, STEP_TUNNEL, Calibrator
from core.profiles import (
    ENGINE_BYEDPI,
    ENGINE_SINGBOX,
    ENGINE_ZAPRET,
    ProfileStore,
    ZAPRET_PRESETS,
)
from core.process_manager import ProcessManager
from core.settings import SettingsStore
from core.singbox import build_config, write_config


class _FakeManager:
    """Менеджер без реальных процессов: только состояние и конфиг."""

    def __init__(self, settings: SettingsStore, store: ProfileStore) -> None:
        self._settings = settings
        self._store = store
        self.starts = 0
        self._next_port = 10810

    @property
    def settings(self):
        return self._settings.value

    def start(self, profiles) -> None:
        self.starts += 1
        # Как в настоящем ProcessManager: byedpi-профилям выдаётся локальный порт.
        for profile in profiles:
            if profile.enabled and profile.active_engine == ENGINE_BYEDPI and profile.local_port is None:
                self._store.update(profile.id, local_port=self._next_port)
                self._next_port += 1


class CalibrationTest(unittest.TestCase):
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
        self.profile = self.store.all()[0]  # YouTube / Браузер
        # Калибровка имеет смысл только для включённого профиля.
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

    def test_step1_success_stops_cascade(self) -> None:
        # Этап 4Б-2: отключаем быструю проверку контрольных URL, чтобы
        # протестировать именно каскад (Шаг 1 → остановка).
        with mock.patch("core.calibrator.select_probe_urls", return_value=[]), \
             mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.success)
        self.assertEqual(result.engine, ENGINE_ZAPRET)
        self.assertEqual(self.stages[0], STEP_HOSTLIST)
        self.assertEqual(self.manager.starts, 1)
        saved = self.store.get(self.profile.id)
        self.assertEqual(saved.active_engine, ENGINE_ZAPRET)

    def test_step2_selects_preset_and_saves_it(self) -> None:
        # Базовая стратегия не работает, первый пресет — работает.
        # Этап 4Б-2: быстрая проверка контрольных URL отключена — тестируем каскад.
        results = [False] + [True] + [False] * 10
        with mock.patch("core.calibrator.select_probe_urls", return_value=[]), \
             mock.patch("core.calibrator.quick_check", side_effect=results):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.success)
        self.assertEqual(result.engine, ENGINE_ZAPRET)
        self.assertIn(STEP_DPI, self.stages)
        expected = list(ZAPRET_PRESETS[0][1])
        self.assertEqual(self.store.get(self.profile.id).strategy_args, expected)

    def test_step2_falls_back_to_byedpi(self) -> None:
        # Все zapret-пресеты проваливаются, ByeDPI-пресет срабатывает через прокси.
        with mock.patch("core.calibrator.quick_check", return_value=False), \
             mock.patch("core.calibrator.check_via_proxy", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.success)
        self.assertEqual(result.engine, ENGINE_BYEDPI)
        saved = self.store.get(self.profile.id)
        self.assertEqual(saved.active_engine, ENGINE_BYEDPI)
        self.assertIsNotNone(saved.local_port)

    def test_step3_without_fallback_reports_clearly(self) -> None:
        # Пустой settings.fallback_url → Шаг 3 уходит в автопул; если ни один
        # источник не отдал узлов — сообщение должно быть понятным.
        with mock.patch("core.calibrator.quick_check", return_value=False), \
             mock.patch("core.calibrator.check_via_proxy", return_value=False), \
             mock.patch("core.calibrator.fetch_and_cache_nodes", return_value=[]):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertFalse(result.success)
        self.assertIn(STEP_TUNNEL, self.stages)
        self.assertIn("ни один источник", result.message)

    def test_step3_uses_tunnel_when_fallback_configured(self) -> None:
        self.settings.save(fallback_url="socks5://127.0.0.1:1080")
        # ByeDPI-пресеты проваливаются, туннель через mixed-порт срабатывает.
        def via_proxy(url, host, port, timeout=2.0):
            return port == self.settings.value.mixed_port

        with mock.patch("core.calibrator.quick_check", return_value=False), \
             mock.patch("core.calibrator.check_via_proxy", side_effect=via_proxy):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.success)
        self.assertEqual(result.engine, ENGINE_SINGBOX)
        self.assertEqual(self.store.get(self.profile.id).active_engine, ENGINE_SINGBOX)


class SingBoxConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_mixed_inbound_and_byedpi_routing(self) -> None:
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_BYEDPI, local_port=10811)
        self.store.set_enabled(telegram.id, True)

        config = build_config(self.store.all(), self.settings.value)
        inbound = config["inbounds"][0]
        self.assertEqual(inbound["type"], "mixed")
        self.assertEqual(inbound["listen"], "127.0.0.1")
        self.assertEqual(inbound["listen_port"], 10808)

        tags = {o["tag"] for o in config["outbounds"]}
        self.assertIn("byedpi-" + telegram.id[:6], tags)
        rules = config["route"]["rules"]
        self.assertTrue(any("api.telegram.org" in r.get("domain_suffix", []) for r in rules))

    def test_fallback_outbound_from_settings(self) -> None:
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        profile = next(p for p in self.store.all() if p.name == "RuTracker")
        self.store.update(profile.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(profile.id, True)

        config = build_config(self.store.all(), self.settings.value)
        fallback = next(o for o in config["outbounds"] if o["tag"] == "fallback")
        self.assertEqual(fallback["server"], "1.2.3.4")
        self.assertEqual(fallback["server_port"], 1080)
        # DoH-сервер описан в секции dns.
        self.assertEqual(config["dns"]["servers"][0]["type"], "https")

    def test_config_is_written_to_disk(self) -> None:
        path = Path(self._tmp.name) / "configs" / "sing-box.json"
        config = build_config(self.store.all(), self.settings.value)
        write_config(path, config)
        self.assertTrue(path.exists())
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["inbounds"][0]["listen_port"], 10808)


if __name__ == "__main__":
    unittest.main()
