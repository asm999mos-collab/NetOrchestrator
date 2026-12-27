"""Тесты автопула публичных серверов (core/free_nodes.py) и Шага 3 калибратора."""

from __future__ import annotations

import base64
import json
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from core.calibrator import STEP_TUNNEL, Calibrator, CalibrationResult
from core.free_nodes import (
    FREE_NODE_SOURCES,
    MAX_POOL_SIZE,
    extract_node_links,
    fetch_and_cache_nodes,
    filter_valid_nodes,
    is_censored_region_node,
    node_endpoint,
    parse_fallback_url,
    pick_fastest_nodes,
)
from core.profiles import ENGINE_SINGBOX, Profile, ProfileStore
from core.settings import SettingsStore
from core.singbox import build_config


# ----------------------------------------------------------------------
# Мок httpx-клиента: отдаёт заготовленные тексты источников
# ----------------------------------------------------------------------
class _FakeResponse:
    def __init__(self, text: str, status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeClient:
    """Мок httpx.Client: url -> текст; отсутствующий URL бросает OSError."""

    pages: dict[str, str] = {}

    def __init__(self, *args, **kwargs) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args) -> bool:
        return False

    def get(self, url: str) -> _FakeResponse:
        if url not in self.pages:
            raise OSError("network down")
        return _FakeResponse(self.pages[url])


def _fake_client_factory(pages: dict[str, str]):
    class _Client(_FakeClient):
        pass

    _Client.pages = pages

    def factory(*args, **kwargs):
        return _Client()

    return factory


# ----------------------------------------------------------------------
# 1. Парсинг plain-text и base64-подписок
# ----------------------------------------------------------------------
class ExtractNodeLinksTest(unittest.TestCase):
    def test_plain_text_lines(self) -> None:
        text = "\n".join([
            "# комментарий",
            "vless://uuid-1@1.1.1.1:443?security=reality&type=tcp#node1",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@2.2.2.2:8388#node2",
            "socks5://3.3.3.3:1080",
            "мусорная строка",
            "",
        ])
        links = extract_node_links(text)
        self.assertEqual(len(links), 3)
        self.assertTrue(links[0].startswith("vless://"))
        self.assertTrue(links[1].startswith("ss://"))
        self.assertTrue(links[2].startswith("socks5://"))

    def test_base64_subscription(self) -> None:
        plain = "\n".join([
            "vless://uuid-2@5.5.5.5:443?type=ws&path=%2Fws#b64node",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@6.6.6.6:8389#b64ss",
        ])
        encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii")
        links = extract_node_links(encoded)
        self.assertEqual(len(links), 2)
        self.assertIn("vless://uuid-2@5.5.5.5:443", links[0])

    def test_duplicates_removed(self) -> None:
        text = "vless://u@1.1.1.1:443\nvless://u@1.1.1.1:443\nss://x@2.2.2.2:8388"
        links = extract_node_links(text)
        self.assertEqual(len(links), 2)

    def test_garbage_base64_returns_empty(self) -> None:
        self.assertEqual(extract_node_links("не base64 !!!"), [])


class FilterValidNodesTest(unittest.TestCase):
    def test_invalid_links_filtered(self) -> None:
        links = [
            "vless://uuid@1.1.1.1:443?security=reality&type=tcp",
            "vless://no-at-sign-here",          # без @ — невалидна
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@2.2.2.2:8388",
            "socks5://3.3.3.3:1080",
            "http://example.com/not-a-node",
        ]
        result = filter_valid_nodes(links)
        self.assertEqual(len(result), 3)
        self.assertNotIn("http://example.com/not-a-node", result)

    def test_limit_applied(self) -> None:
        links = [f"socks5://10.0.0.{i}:{1080 + i}" for i in range(1, MAX_POOL_SIZE + 50)]
        result = filter_valid_nodes(links, limit=MAX_POOL_SIZE)
        self.assertEqual(len(result), MAX_POOL_SIZE)

    def test_max_pool_size_is_300(self) -> None:
        """Проверяем, что MAX_POOL_SIZE увеличен до 300."""
        self.assertEqual(MAX_POOL_SIZE, 300)


class NodeEndpointTest(unittest.TestCase):
    def test_endpoint_extraction(self) -> None:
        self.assertEqual(node_endpoint("vless://u@1.2.3.4:443?type=tcp"), ("1.2.3.4", 443))
        self.assertEqual(node_endpoint("socks5://host.example:1080"), ("host.example", 1080))
        self.assertIsNone(node_endpoint("не ссылка"))


# ----------------------------------------------------------------------
# 1Б. Фильтр серверов РФ/Ирана (is_censored_region_node)
# ----------------------------------------------------------------------
class CensoredRegionNodeTest(unittest.TestCase):
    def test_flags_detected(self) -> None:
        self.assertTrue(is_censored_region_node("vless://u@1.1.1.1:443#RU 🇷🇺 Moscow"))
        self.assertTrue(is_censored_region_node("ss://x@2.2.2.2:8388#iran 🇮🇷 tehran"))

    def test_keywords_detected(self) -> None:
        for url in (
            "vless://u@1.1.1.1:443#russia-node",
            "vless://u@1.1.1.1:443#moscow-01",
            "vless://u@1.1.1.1:443#Iran-Tehran",
            "vless://u@1.1.1.1:443#irancell",
            "vless://u@1.1.1.1:443#hamrah",
        ):
            with self.subTest(url=url):
                self.assertTrue(is_censored_region_node(url))

    def test_ru_ir_domains_detected(self) -> None:
        # .ru/.ir в хосте.
        self.assertTrue(is_censored_region_node("vless://u@server.ru:443?type=tcp"))
        self.assertTrue(is_censored_region_node("vless://u@node.example.ir:443"))
        # .ru/.ir во фрагменте после # (подпись узла с доменом).
        self.assertTrue(is_censored_region_node("vless://u@1.2.3.4:443#node.moscow.ru"))
        self.assertTrue(is_censored_region_node("ss://x@5.6.7.8:8388#tehran.ir"))

    def test_clean_nodes_pass(self) -> None:
        for url in (
            "vless://u@1.1.1.1:443?security=reality&type=tcp#nl-free",
            "ss://YWVz@9.9.9.9:8388#germany",
            "socks5://de.example.com:1080",
            "vless://u@1.1.1.1:443#turkey",
        ):
            with self.subTest(url=url):
                self.assertFalse(is_censored_region_node(url))

    def test_fetch_filters_censored_nodes(self) -> None:
        text = "\n".join([
            "vless://u@1.1.1.1:443?type=tcp#netherlands",
            "vless://u@2.2.2.2:443?type=tcp#moscow 🇷🇺",
            "vless://u@3.3.3.3:443?type=tcp#tehran.ir",
            "ss://YWVz@4.4.4.4:8388#iran 🇮🇷",
            "socks5://5.5.5.5:1080#frankfurt",
        ])
        pages = {"https://src.test/a": text}
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "free_nodes.json"
            with mock.patch("core.free_nodes.httpx.Client", _fake_client_factory(pages)):
                nodes = fetch_and_cache_nodes(cache, sources=("https://src.test/a",))
        self.assertEqual(nodes, [
            "vless://u@1.1.1.1:443?type=tcp#netherlands",
            "socks5://5.5.5.5:1080#frankfurt",
        ])


# ----------------------------------------------------------------------
# 2. Кэширование в JSON
# ----------------------------------------------------------------------
class FetchAndCacheNodesTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cache = Path(self._tmp.name) / "free_nodes.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_fresh_cache_is_returned_without_network(self) -> None:
        payload = {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "nodes": ["socks5://1.1.1.1:1080"],
        }
        self.cache.write_text(json.dumps(payload), encoding="utf-8")
        with mock.patch("core.free_nodes.httpx.Client") as client_mock:
            nodes = fetch_and_cache_nodes(self.cache)
        self.assertEqual(nodes, ["socks5://1.1.1.1:1080"])
        client_mock.assert_not_called()

    def test_stale_cache_is_refreshed(self) -> None:
        old = datetime.now(timezone.utc) - timedelta(hours=7)
        payload = {"updated_at": old.isoformat(), "nodes": ["socks5://old:1"]}
        self.cache.write_text(json.dumps(payload), encoding="utf-8")

        pages = {"https://src.test/a": "socks5://9.9.9.9:1080\nvless://u@8.8.8.8:443"}
        sources = ("https://src.test/a",)
        with mock.patch("core.free_nodes.httpx.Client", _fake_client_factory(pages)):
            nodes = fetch_and_cache_nodes(self.cache, max_age_sec=21600, sources=sources)

        self.assertIn("socks5://9.9.9.9:1080", nodes)
        self.assertIn("vless://u@8.8.8.8:443", nodes)
        saved = json.loads(self.cache.read_text(encoding="utf-8"))
        self.assertEqual(saved["nodes"], nodes)
        self.assertIn("updated_at", saved)

    def test_force_bypasses_cache(self) -> None:
        payload = {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "nodes": ["socks5://1.1.1.1:1080"],
        }
        self.cache.write_text(json.dumps(payload), encoding="utf-8")
        pages = {"https://src.test/a": "socks5://7.7.7.7:1080"}
        sources = ("https://src.test/a",)
        with mock.patch("core.free_nodes.httpx.Client", _fake_client_factory(pages)):
            nodes = fetch_and_cache_nodes(self.cache, force=True, sources=sources)
        self.assertEqual(nodes, ["socks5://7.7.7.7:1080"])

    def test_unreachable_source_is_skipped(self) -> None:
        # Один источник доступен, другой — нет: второй пропускается без падения.
        pages = {"https://src.test/ok": "socks5://4.4.4.4:1080"}
        sources = ("https://src.test/ok", "https://src.test/dead")
        with mock.patch("core.free_nodes.httpx.Client", _fake_client_factory(pages)):
            nodes = fetch_and_cache_nodes(self.cache, sources=sources)
        self.assertEqual(nodes, ["socks5://4.4.4.4:1080"])

    def test_all_sources_down_returns_empty_and_writes_cache(self) -> None:
        with mock.patch("core.free_nodes.httpx.Client", _fake_client_factory({})):
            nodes = fetch_and_cache_nodes(self.cache, sources=("https://src.test/x",))
        self.assertEqual(nodes, [])
        self.assertTrue(self.cache.exists())

    def test_base64_subscription_in_source(self) -> None:
        plain = "vless://u@5.5.5.5:443?type=tcp#b64"
        encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii")
        pages = {"https://src.test/b64": encoded}
        with mock.patch("core.free_nodes.httpx.Client", _fake_client_factory(pages)):
            nodes = fetch_and_cache_nodes(self.cache, sources=("https://src.test/b64",))
        self.assertEqual(nodes, [plain])


# ----------------------------------------------------------------------
# 3. Мок TCP-отбора быстрых узлов
# ----------------------------------------------------------------------
class PickFastestNodesTest(unittest.TestCase):
    def test_sorted_by_rtt_and_dead_filtered(self) -> None:
        nodes = [
            "socks5://fast:1",
            "socks5://slow:2",
            "socks5://dead:3",
            "socks5://mid:4",
        ]
        latencies = {"fast": 0.01, "slow": 0.5, "mid": 0.1}

        def fake_ping(link: str, timeout: float):
            host = node_endpoint(link)[0]
            if host == "dead":
                return None
            return link, latencies[host]

        with mock.patch("core.free_nodes._ping", side_effect=fake_ping):
            picked = pick_fastest_nodes(nodes, limit=2)

        self.assertEqual(picked, ["socks5://fast:1", "socks5://mid:4"])

    def test_limit_respected(self) -> None:
        nodes = [f"socks5://h{i}:1" for i in range(10)]
        with mock.patch("core.free_nodes._ping", side_effect=lambda link, t: (link, 0.05)):
            picked = pick_fastest_nodes(nodes, limit=3)
        self.assertEqual(len(picked), 3)

    def test_real_socket_connection(self) -> None:
        # Живой TCP-сервер на loopback: узел должен быть отобран.
        import socket as _socket

        server = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            picked = pick_fastest_nodes([f"socks5://127.0.0.1:{port}"], limit=1, timeout=1.0)
            self.assertEqual(picked, [f"socks5://127.0.0.1:{port}"])
        finally:
            server.close()

    def test_empty_input(self) -> None:
        self.assertEqual(pick_fastest_nodes([], limit=5), [])


# ----------------------------------------------------------------------
# 4. build_config: fallback_url из активных singbox-профилей
# ----------------------------------------------------------------------
class BuildConfigProfileFallbackTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_profile_fallback_used_when_settings_empty(self) -> None:
        profile = next(p for p in self.store.all() if p.name == "RuTracker")
        self.store.update(
            profile.id,
            active_engine=ENGINE_SINGBOX,
            fallback_url="socks5://77.88.99.10:1080",
        )
        self.store.set_enabled(profile.id, True)

        config = build_config(self.store.all(), self.settings.value)
        fallback = next(o for o in config["outbounds"] if o["tag"] == "fallback")
        self.assertEqual(fallback["server"], "77.88.99.10")
        self.assertEqual(fallback["server_port"], 1080)

    def test_settings_fallback_takes_precedence(self) -> None:
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        profile = next(p for p in self.store.all() if p.name == "RuTracker")
        self.store.update(
            profile.id,
            active_engine=ENGINE_SINGBOX,
            fallback_url="socks5://77.88.99.10:1080",
        )
        self.store.set_enabled(profile.id, True)

        config = build_config(self.store.all(), self.settings.value)
        fallback = next(o for o in config["outbounds"] if o["tag"] == "fallback")
        self.assertEqual(fallback["server"], "1.2.3.4")

    def test_no_fallback_anywhere_blocks(self) -> None:
        profile = next(p for p in self.store.all() if p.name == "RuTracker")
        self.store.update(profile.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(profile.id, True)

        config = build_config(self.store.all(), self.settings.value)
        tags = {o["tag"] for o in config["outbounds"]}
        self.assertNotIn("fallback", tags)


# ----------------------------------------------------------------------
# 5. Шаг 3 калибратора: автопул при пустом settings.fallback_url
# ----------------------------------------------------------------------
class _FakeManager:
    def __init__(self, settings: SettingsStore, store: ProfileStore, configs_dir: Path) -> None:
        self._settings = settings
        self._store = store
        self._configs_dir = configs_dir
        self.starts = 0

    @property
    def settings(self):
        return self._settings.value

    @property
    def singbox_config_path(self) -> Path:
        return self._configs_dir / "sing-box.json"

    @property
    def singbox_path(self) -> Path:
        return self._configs_dir / "sing-box.exe"

    def start(self, profiles) -> None:
        self.starts += 1


class Step3AutoPoolTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.configs_dir = root / "configs"
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()
        self.manager = _FakeManager(self.settings, self.store, self.configs_dir)
        self.calibrator = Calibrator(self.store, self.manager, configs_dir=self.configs_dir)
        self.stages: list[str] = []
        self.profile = self.store.all()[0]
        self.store.set_enabled(self.profile.id, True)
        for name in ("ZAPRET_INIT_DELAY", "BYEDPI_INIT_DELAY"):
            patcher = mock.patch(f"core.calibrator.{name}", 0.0)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch("core.calibrator.port_in_use", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _record(self, profile_id: str, text: str) -> None:
        self.stages.append(text)

    def test_auto_pool_success_saves_node_and_engine(self) -> None:
        """Успех Шага 3: первый живой узел параллельного батч-теста
        сохраняется в профиль, движки перезапускаются РОВНО ОДИН раз."""
        nodes = ["socks5://10.0.0.1:1080", "socks5://10.0.0.2:1080", "socks5://10.0.0.3:1080"]
        with mock.patch("core.calibrator.fetch_and_cache_nodes", return_value=nodes), \
             mock.patch("core.calibrator.pick_fastest_nodes", return_value=nodes), \
             mock.patch.object(
                 Calibrator, "_probe_nodes_parallel", return_value="socks5://10.0.0.2:1080"
             ) as probe_mock:
            result = self.calibrator._step3_tunnel(self.profile, self._record)

        self.assertTrue(result.success)
        self.assertEqual(result.engine, ENGINE_SINGBOX)
        self.assertIn("авто-туннель sing-box", result.message)
        saved = self.store.get(self.profile.id)
        self.assertEqual(saved.fallback_url, "socks5://10.0.0.2:1080")
        self.assertEqual(saved.active_engine, ENGINE_SINGBOX)
        probe_mock.assert_called_once()
        # Батч-тест получил весь список кандидатов.
        self.assertEqual(probe_mock.call_args.args[1], nodes)
        # Основные движки перезапускаются один раз (быстрый путь Шага 3).
        self.assertEqual(self.manager.starts, 1)

    def test_auto_pool_no_nodes_reports_clearly(self) -> None:
        with mock.patch("core.calibrator.fetch_and_cache_nodes", return_value=[]):
            result = self.calibrator._step3_tunnel(self.profile, self._record)

        self.assertFalse(result.success)
        self.assertIn("ни один источник", result.message)
        self.assertIn(STEP_TUNNEL, self.stages)

    def test_auto_pool_no_fast_nodes_reports_clearly(self) -> None:
        with mock.patch("core.calibrator.fetch_and_cache_nodes", return_value=["socks5://1.1.1.1:1080"]), \
             mock.patch("core.calibrator.pick_fastest_nodes", return_value=[]):
            result = self.calibrator._step3_tunnel(self.profile, self._record)

        self.assertFalse(result.success)
        self.assertIn("не ответил на TCP-проверку", result.message)

    def test_auto_pool_all_candidates_fail(self) -> None:
        """Все узлы батч-теста мертвы: профиль остаётся нетронутым,
        движки не перезапускаются."""
        nodes = ["socks5://10.0.0.1:1080", "socks5://10.0.0.2:1080"]
        with mock.patch("core.calibrator.fetch_and_cache_nodes", return_value=nodes), \
             mock.patch("core.calibrator.pick_fastest_nodes", return_value=nodes), \
             mock.patch.object(Calibrator, "_probe_nodes_parallel", return_value=None):
            result = self.calibrator._step3_tunnel(self.profile, self._record)

        self.assertFalse(result.success)
        self.assertIn("ни один из быстрых публичных серверов", result.message)
        # Неудачные узлы не остаются в профиле.
        self.assertEqual(self.store.get(self.profile.id).fallback_url, "")
        self.assertEqual(self.manager.starts, 0)

    def test_user_fallback_checked_first(self) -> None:
        self.settings.save(fallback_url="socks5://127.0.0.1:1080")
        with mock.patch("core.calibrator.fetch_and_cache_nodes") as fetch_mock, \
             mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator._step3_tunnel(self.profile, self._record)

        self.assertTrue(result.success)
        fetch_mock.assert_not_called()

    def test_auto_pool_uses_cache_path_in_configs_dir(self) -> None:
        seen: list[Path] = []

        def fake_fetch(cache_path: Path, **kwargs) -> list[str]:
            seen.append(cache_path)
            return []

        with mock.patch("core.calibrator.fetch_and_cache_nodes", side_effect=fake_fetch):
            self.calibrator._step3_tunnel(self.profile, self._record)

        self.assertEqual(seen, [self.configs_dir / "free_nodes.json"])

    def test_try_fallback_url_uses_generate_204_with_min_bytes_0(self) -> None:
        """_try_fallback_url проверяет узел через generate_204 с min_bytes=0
        (204 No Content возвращает 0 байт, quick_check с дефолтным min_bytes
        отбросил бы его как «шейпинг»)."""
        from core.calibrator import FALLBACK_CHECK_TIMEOUT

        profile = self.store.all()[0]
        self.store.set_enabled(profile.id, True)
        node_url = "socks5://10.0.0.1:1080"

        with mock.patch.object(Calibrator, "_apply_and_check", return_value=True) as apply_mock:
            result = self.calibrator._try_fallback_url(profile.id, node_url)

        self.assertTrue(result)
        apply_mock.assert_called_once_with(
            profile.id, timeout=FALLBACK_CHECK_TIMEOUT, via_proxy=True
        )
        saved = self.store.get(profile.id)
        self.assertEqual(saved.fallback_url, node_url)
        self.assertEqual(saved.active_engine, ENGINE_SINGBOX)

    def test_step3_telegram_profile_probes_api_telegram_org(self) -> None:
        """Для Telegram-профиля Шаг 3 проверяет кандидата через
        https://api.telegram.org (min_bytes=0, любой ответ < 500), а не
        generate_204: выбираться должен узел, через который реально
        проходят дата-центры Telegram."""
        from core.calibrator import FALLBACK_CHECK_TIMEOUT

        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.set_enabled(telegram.id, True)

        with mock.patch("core.calibrator.quick_check", return_value=True) as check_mock:
            ok = self.calibrator._apply_and_check(
                telegram.id, timeout=FALLBACK_CHECK_TIMEOUT, via_proxy=True
            )

        self.assertTrue(ok)
        check_mock.assert_called_once()
        args, kwargs = check_mock.call_args
        self.assertEqual(args[0], "https://api.telegram.org")
        self.assertEqual(kwargs.get("min_bytes"), 0)

    def test_step3_non_telegram_profile_probes_generate_204(self) -> None:
        """Для остальных профилей Шаг 3 по-прежнему проверяет через
        https://www.google.com/generate_204 с min_bytes=0."""
        from core.calibrator import FALLBACK_CHECK_TIMEOUT

        rutracker = next(p for p in self.store.all() if p.name == "RuTracker")
        self.store.set_enabled(rutracker.id, True)

        with mock.patch("core.calibrator.quick_check", return_value=True) as check_mock:
            ok = self.calibrator._apply_and_check(
                rutracker.id, timeout=FALLBACK_CHECK_TIMEOUT, via_proxy=True
            )

        self.assertTrue(ok)
        args, kwargs = check_mock.call_args
        self.assertEqual(args[0], "https://www.google.com/generate_204")
        self.assertEqual(kwargs.get("min_bytes"), 0)


# ----------------------------------------------------------------------
# 5Б. Параллельный батч-тест узлов Шага 3 (_probe_nodes_parallel/_probe_node)
# ----------------------------------------------------------------------
class ProbeNodesParallelTest(unittest.TestCase):
    """Параллельный батч-тест: пачки по 6 временных sing-box вместо
    последовательных перезапусков всех движков на каждый из 30 узлов."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.configs_dir = root / "configs"
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()
        self.manager = _FakeManager(self.settings, self.store, self.configs_dir)
        self.calibrator = Calibrator(self.store, self.manager, configs_dir=self.configs_dir)
        self.profile = self.store.all()[0]
        self.store.set_enabled(self.profile.id, True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @staticmethod
    def _fake_allocate():
        """allocate_port: последовательно выдаёт порты 21810, 21811, …"""
        ports = iter(range(21810, 21880))
        return mock.patch(
            "core.calibrator.allocate_port", side_effect=lambda *a, **k: next(ports)
        )

    def test_first_alive_node_in_batch_returned(self) -> None:
        """Живой узел в первой пачке возвращается немедленно; вторая пачка
        не запускается."""
        nodes = [f"socks5://10.0.0.{i}:1080" for i in range(1, 11)]
        probed: list[str] = []

        def fake_probe(node_url, port, probe_url, found_event=None):
            probed.append(node_url)
            return node_url == "socks5://10.0.0.3:1080"

        with mock.patch.object(Calibrator, "_probe_node", side_effect=fake_probe), \
             self._fake_allocate():
            alive = self.calibrator._probe_nodes_parallel(self.profile, nodes, batch_size=6)

        self.assertEqual(alive, "socks5://10.0.0.3:1080")
        # В первой пачке — ровно 6 узлов, вторая пачка не нужна.
        self.assertEqual(len(probed), 6)

    def test_batches_of_six_when_no_alive(self) -> None:
        """10 узлов при batch_size=6: обе пачки (6 + 4) протестированы,
        результат — None."""
        nodes = [f"socks5://10.0.0.{i}:1080" for i in range(1, 11)]
        probed: list[str] = []

        def fake_probe(node_url, port, probe_url, found_event=None):
            probed.append(node_url)
            return False

        with mock.patch.object(Calibrator, "_probe_node", side_effect=fake_probe), \
             self._fake_allocate():
            alive = self.calibrator._probe_nodes_parallel(self.profile, nodes, batch_size=6)

        self.assertIsNone(alive)
        self.assertEqual(len(probed), 10)

    def test_each_worker_gets_unique_port(self) -> None:
        """Порты пачки резервируются последовательно: воркеры не дублируются."""
        nodes = [f"socks5://10.0.0.{i}:1080" for i in range(1, 7)]
        seen_ports: list[int] = []

        def fake_probe(node_url, port, probe_url, found_event=None):
            seen_ports.append(port)
            return False

        with mock.patch.object(Calibrator, "_probe_node", side_effect=fake_probe), \
             self._fake_allocate():
            self.calibrator._probe_nodes_parallel(self.profile, nodes, batch_size=6)

        self.assertEqual(len(seen_ports), 6)
        self.assertEqual(len(set(seen_ports)), 6)

    def test_probe_url_depends_on_profile(self) -> None:
        """Telegram-профиль батч-тестируется через api.telegram.org,
        остальные — через generate_204."""
        seen_urls: list[str] = []

        def fake_probe(node_url, port, probe_url, found_event=None):
            seen_urls.append(probe_url)
            return False

        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.set_enabled(telegram.id, True)
        with mock.patch.object(Calibrator, "_probe_node", side_effect=fake_probe), \
             self._fake_allocate():
            self.calibrator._probe_nodes_parallel(telegram, ["socks5://1.1.1.1:1080"])
        self.assertEqual(seen_urls, ["https://api.telegram.org"])

        seen_urls.clear()
        with mock.patch.object(Calibrator, "_probe_node", side_effect=fake_probe), \
             self._fake_allocate():
            self.calibrator._probe_nodes_parallel(self.profile, ["socks5://1.1.1.1:1080"])
        self.assertEqual(seen_urls, ["https://www.google.com/generate_204"])

    def test_probe_node_builds_minimal_singbox_config(self) -> None:
        """_probe_node поднимает временный sing-box с минимальным конфигом
        (mixed-inbound на выданном порту + outbound из parse_fallback_url),
        проверяет контрольный URL через socks5h с min_bytes=0 и завершает
        временный процесс."""
        from core.calibrator import FALLBACK_CHECK_TIMEOUT

        # Фейковый бинарник sing-box, чтобы пройти проверку is_file().
        fake_bin = self.manager.singbox_path
        fake_bin.parent.mkdir(parents=True, exist_ok=True)
        fake_bin.write_bytes(b"MZ")

        captured: dict = {}

        class _FakeProc:
            def __init__(self) -> None:
                self.returncode = None

            def poll(self):
                return self.returncode

        def fake_popen(command, **kwargs):
            captured["command"] = command
            captured["kwargs"] = kwargs
            # Конфиг читаем сразу — файл пишется до Popen.
            captured["config"] = json.loads(Path(command[-1]).read_text(encoding="utf-8"))
            return _FakeProc()

        with mock.patch("core.calibrator.subprocess.Popen", side_effect=fake_popen), \
             mock.patch("core.calibrator._port_listening", return_value=True), \
             mock.patch("core.calibrator.quick_check", return_value=True) as check_mock, \
             mock.patch("core.calibrator._terminate") as term_mock:
            ok = self.calibrator._probe_node(
                "socks5://77.88.99.10:1080", 21815, "https://www.google.com/generate_204"
            )

        self.assertTrue(ok)
        self.assertEqual(captured["command"][:2], [str(fake_bin), "run"])
        self.assertEqual(captured["command"][2], "-c")
        config = captured["config"]
        inbound = config["inbounds"][0]
        self.assertEqual(inbound["type"], "mixed")
        self.assertEqual(inbound["listen"], "127.0.0.1")
        self.assertEqual(inbound["listen_port"], 21815)
        outbound = next(o for o in config["outbounds"] if o["type"] in ["socks", "vless", "shadowsocks"])
        self.assertEqual(outbound["tag"], "proxy")
        # DoH детурится в сам узел (литеральный IP — без цикла резолва),
        # адрес узла резолвится локальным DNS.
        doh = next(s for s in config["dns"]["servers"] if s["tag"] == "probe-doh")
        self.assertEqual(doh["server"], "1.1.1.1")
        self.assertEqual(doh["detour"], "proxy")
        self.assertEqual(config["route"]["default_domain_resolver"], "probe-local")
        # Проверка через временный inbound, min_bytes=0, таймаут 2.5 с.
        args, kwargs = check_mock.call_args
        self.assertEqual(args[0], "https://www.google.com/generate_204")
        self.assertEqual(kwargs["proxy_url"], "socks5h://127.0.0.1:21815")
        self.assertEqual(kwargs["min_bytes"], 0)
        self.assertEqual(kwargs["timeout"], FALLBACK_CHECK_TIMEOUT)
        # Временный процесс завершён.
        term_mock.assert_called_once()

    def test_probe_node_config_has_final_proxy(self) -> None:
        """Временный конфиг батч-теста: route.final = 'proxy', outbound.tag = 'proxy'."""
        fake_bin = Path("/tmp/fake_singbox.exe")
        fake_bin.parent.mkdir(parents=True, exist_ok=True)
        fake_bin.write_bytes(b"MZ")

        # Мокируем Path.is_file чтобы всегда возвращать True для нашего файла
        original_is_file = Path.is_file
        def mock_is_file(path):
            if str(path) == "/tmp/fake_singbox.exe":
                return True
            return original_is_file(path)

        with mock.patch("core.calibrator.subprocess.Popen"), \
             mock.patch("core.calibrator._port_listening", return_value=True), \
             mock.patch("core.calibrator.quick_check", return_value=True), \
             mock.patch("core.calibrator._terminate"), \
             mock.patch("pathlib.Path.is_file", side_effect=mock_is_file):
            # Мокируем self._manager.singbox_path
            self.calibrator._manager = mock.Mock()
            self.calibrator._manager.singbox_path = fake_bin
            
            ok = self.calibrator._probe_node(
                "socks5://77.88.99.10:1080", 21815, "https://www.google.com/generate_204"
            )
        
        self.assertTrue(ok)
        
        # Проверяем, что конфиг имеет правильную маршрутизацию
        config = self.calibrator._probe_node_config(
            "socks5://77.88.99.10:1080", 21815
        )
        
        # outbound должен иметь tag "proxy"
        outbound = next(o for o in config["outbounds"] if o["type"] in ["socks", "vless", "shadowsocks"])
        self.assertEqual(outbound["tag"], "proxy")
        
        # route.final должен быть "proxy"
        self.assertEqual(config["route"]["final"], "proxy")
        
        # DNS-сервер 1.1.1.1 с detour в proxy
        doh = next(s for s in config["dns"]["servers"] if s["tag"] == "probe-doh")
        self.assertEqual(doh["server"], "1.1.1.1")
        self.assertEqual(doh["detour"], "proxy")
        
        # Правило маршрутизации: inbound -> proxy
        rules = config["route"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["inbound"], "probe-in")
        self.assertEqual(rules[0]["outbound"], "proxy")

    def test_probe_node_dead_node_returns_false(self) -> None:
        """Мёртвый узел (quick_check=False) — False, процесс завершён."""
        fake_bin = self.manager.singbox_path
        fake_bin.parent.mkdir(parents=True, exist_ok=True)
        fake_bin.write_bytes(b"MZ")

        class _FakeProc:
            def __init__(self) -> None:
                self.returncode = None

            def poll(self):
                return self.returncode

        with mock.patch("core.calibrator.subprocess.Popen", return_value=_FakeProc()), \
             mock.patch("core.calibrator._port_listening", return_value=True), \
             mock.patch("core.calibrator.quick_check", return_value=False), \
             mock.patch("core.calibrator._terminate") as term_mock:
            ok = self.calibrator._probe_node(
                "socks5://10.255.255.1:1080", 21816, "https://www.google.com/generate_204"
            )

        self.assertFalse(ok)
        term_mock.assert_called_once()

    def test_probe_node_unparseable_url_skips_popen(self) -> None:
        """Нераспознанный URL узла — False без запуска временного sing-box."""
        with mock.patch("core.calibrator.subprocess.Popen") as popen_mock:
            ok = self.calibrator._probe_node(
                "не ссылка", 21817, "https://www.google.com/generate_204"
            )
        self.assertFalse(ok)
        popen_mock.assert_not_called()

    def test_probe_node_missing_singbox_binary(self) -> None:
        """Без sing-box.exe батч-тест не запускается (процесс не поднимается)."""
        with mock.patch("core.calibrator.subprocess.Popen") as popen_mock:
            ok = self.calibrator._probe_node(
                "socks5://10.0.0.1:1080", 21818, "https://www.google.com/generate_204"
            )
        self.assertFalse(ok)
        popen_mock.assert_not_called()


class ProfileFallbackUrlPersistenceTest(unittest.TestCase):
    def test_fallback_url_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            store = ProfileStore(path)
            store.load()
            profile = store.all()[0]
            store.update(profile.id, fallback_url="vless://u@1.1.1.1:443?type=tcp")

            reloaded = ProfileStore(path)
            reloaded.load()
            saved = reloaded.get(profile.id)
            self.assertEqual(saved.fallback_url, "vless://u@1.1.1.1:443?type=tcp")

    def test_fallback_url_in_to_dict(self) -> None:
        profile = Profile(name="X", fallback_url="socks5://2.2.2.2:1080")
        self.assertEqual(profile.to_dict()["fallback_url"], "socks5://2.2.2.2:1080")


class FreeNodeSourcesTest(unittest.TestCase):
    """Проверка актуальных источников в FREE_NODE_SOURCES."""

    def test_new_sources_present(self) -> None:
        """Проверяем наличие новых рабочих источников."""
        expected_sources = [
            "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/all_extracted_configs.txt",
            "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
            "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/mix",
            "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
        ]
        for source in expected_sources:
            with self.subTest(source=source):
                self.assertIn(source, FREE_NODE_SOURCES)

    def test_broken_sources_removed(self) -> None:
        """Проверяем, что битые источники удалены."""
        broken_sources = [
            "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub1-russia.txt",
            "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub2-russia.txt",
            "https://raw.githubusercontent.com/sakha1398/v2ray/master/all.txt",
            "https://raw.githubusercontent.com/MhT7/v2ray_config/main/config.txt",
            "https://raw.githubusercontent.com/a234677623/config/main/0801.txt",
        ]
        for source in broken_sources:
            with self.subTest(source=source):
                self.assertNotIn(source, FREE_NODE_SOURCES)

    def test_working_sources_kept(self) -> None:
        """Проверяем, что рабочие источники сохранены."""
        working_sources = [
            "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
            "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
        ]
        for source in working_sources:
            with self.subTest(source=source):
                self.assertIn(source, FREE_NODE_SOURCES)

    def test_free_node_candidates_increased(self) -> None:
        """FREE_NODE_CANDIDATES увеличен до 30 для быстрого батч-отбора."""
        from core.calibrator import FREE_NODE_CANDIDATES
        self.assertEqual(FREE_NODE_CANDIDATES, 30)

    def test_fallback_check_timeout_reduced(self) -> None:
        """FALLBACK_CHECK_TIMEOUT уменьшен до 2.5 сек, чтобы узлы не висели по 15 сек."""
        from core.calibrator import FALLBACK_CHECK_TIMEOUT
        self.assertEqual(FALLBACK_CHECK_TIMEOUT, 2.5)


if __name__ == "__main__":
    unittest.main()
