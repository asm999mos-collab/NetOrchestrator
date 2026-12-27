"""Этап 4Б-2: контроль замедления (шейпинга) и двухрежимная калибровка.

* ``quick_check``: медленная отдача чанков без EOF до таймаута → ``False``;
  быстрая отдача ≥ 64 КБ или честный EOF < 64 КБ → ``True``;
* ``select_probe_urls``: 3–5 разнотипных контрольных URL (корень, API, CDN);
* быстрая калибровка: успех только если прошли **все** контрольные URL;
* глубокая калибровка: отсеивает мёртвые домены и проверяет все живые.
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx

from core.calibrator import Calibrator, select_probe_urls
from core.checker import quick_check
from core.profiles import (
    BYEDPI_PRESETS,
    ENGINE_BYEDPI,
    ENGINE_ZAPRET,
    YOUTUBE_DOMAINS,
    YOUTUBE_STRATEGY,
    ZAPRET_PRESETS,
    Profile,
    ProfileStore,
    default_profiles,
)
from core.settings import SettingsStore


# ----------------------------------------------------------------------
# Мок httpx-клиента для проверки шейпинга
# ----------------------------------------------------------------------
class _FakeStreamResponse:
    """Мок потокового ответа: чанки отдаются с заданной задержкой."""

    def __init__(self, status_code: int, chunks: list[bytes], delay: float = 0.0) -> None:
        self.status_code = status_code
        self._chunks = chunks
        self._delay = delay

    def __enter__(self):
        return self

    def __exit__(self, *args) -> bool:
        return False

    def iter_bytes(self, chunk_size=None):
        for chunk in self._chunks:
            if self._delay:
                time.sleep(self._delay)
            yield chunk


class _FakeClient:
    """Мок httpx.Client: не ходит в сеть, отдаёт заготовленные чанки."""

    response: _FakeStreamResponse

    def __init__(self, *args, **kwargs) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args) -> bool:
        return False

    def stream(self, method, url):
        return self.response


def _fake_client_factory(response: _FakeStreamResponse):
    def factory(*args, **kwargs):
        client = _FakeClient()
        client.response = response
        return client

    return factory


class _FakeManager:
    """Менеджер без процессов: только считает запуски."""

    def __init__(self, settings: SettingsStore) -> None:
        self._settings = settings
        self.starts = 0

    @property
    def settings(self):
        return self._settings.value

    def start(self, profiles) -> None:
        self.starts += 1


# ----------------------------------------------------------------------
# 1. Контроль замедления (шейпинга) в quick_check
# ----------------------------------------------------------------------
class ShapingCheckTest(unittest.TestCase):
    """Проверка: шейпинг провайдера (мало байт без EOF) ≠ честный EOF."""

    def _check(self, response: _FakeStreamResponse, timeout: float = 0.4) -> bool:
        # proxy_url задан — DNS-проверка заглушек пропускается,
        # проверяем только логику замеров передачи данных.
        with mock.patch("core.checker.httpx.Client", _fake_client_factory(response)):
            return quick_check(
                "https://example.com",
                proxy_url="socks5h://127.0.0.1:1080",
                timeout=timeout,
                min_bytes=65536,
            )

    def test_slow_chunks_without_eof_until_timeout_is_false(self) -> None:
        # Искусственный шейпинг: чанки по 1 КБ с задержкой, EOF не наступает.
        response = _FakeStreamResponse(200, [b"x" * 1024] * 100, delay=0.15)
        self.assertFalse(self._check(response, timeout=0.4))

    def test_fast_delivery_of_64kb_is_true(self) -> None:
        # Быстрая отдача: 70 КБ одним чанком в пределах таймаута.
        response = _FakeStreamResponse(200, [b"x" * 70 * 1024])
        self.assertTrue(self._check(response, timeout=2.0))

    def test_honest_eof_below_min_bytes_is_true(self) -> None:
        # Честный EOF: сервер отдал весь маленький ответ целиком.
        response = _FakeStreamResponse(200, [b"<html>ok</html>"])
        self.assertTrue(self._check(response, timeout=2.0))

    def test_empty_body_honest_eof_is_true(self) -> None:
        # Пустое тело (например, 204/пустой API-ответ) — честный EOF.
        response = _FakeStreamResponse(204, [])
        self.assertTrue(self._check(response, timeout=2.0))

    def test_status_500_is_false(self) -> None:
        response = _FakeStreamResponse(503, [b"x" * 70 * 1024])
        self.assertFalse(self._check(response, timeout=2.0))

    def test_dns_stub_protection_kept_for_direct_check(self) -> None:
        # При proxy_url=None защита от DNS-заглушек сохраняется:
        # loopback-резолв → False без HTTP-запроса.
        import socket

        addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        with mock.patch("socket.getaddrinfo", return_value=addrinfo), \
             mock.patch("core.checker.httpx.Client") as client_mock:
            self.assertFalse(quick_check("https://www.youtube.com/generate_204"))
            client_mock.assert_not_called()


# ----------------------------------------------------------------------
# 1Б. FIX-1: прокси в httpx 0.28+ (аргумент ``proxy=``) и ImportError
# ----------------------------------------------------------------------
class ProxyKwargTest(unittest.TestCase):
    """httpx >= 0.28: удалён аргумент ``proxies=``, используется ``proxy=``."""

    def test_httpx_028_plus_uses_proxy_kwarg(self) -> None:
        version = tuple(int(x) for x in httpx.__version__.split(".")[:2])
        self.assertGreaterEqual(version, (0, 28), "в окружении должен быть httpx >= 0.28")

        with mock.patch("core.checker.httpx.Client") as client_cls:
            client_cls.return_value.__enter__.return_value.stream.return_value.__enter__.return_value \
                .status_code = 200
            client_cls.return_value.__enter__.return_value.stream.return_value.__enter__.return_value \
                .iter_bytes.return_value = iter([b"x" * 70000])
            result = quick_check(
                "https://example.com", proxy_url="socks5h://127.0.0.1:1080"
            )

        self.assertTrue(result)
        kwargs = client_cls.call_args.kwargs
        self.assertEqual(kwargs.get("proxy"), "socks5h://127.0.0.1:1080")
        self.assertNotIn("proxies", kwargs, "аргумент proxies= удалён в httpx 0.28+")

    def test_old_httpx_uses_proxies_kwarg(self) -> None:
        # Ветка для httpx < 0.28: строковое сравнение версий больше не
        # используется, но старый аргумент должен сохраняться для старых версий.
        with mock.patch("core.checker.httpx.Client") as client_cls, \
             mock.patch.object(httpx, "__version__", "0.27.0"):
            client_cls.return_value.__enter__.return_value.stream.return_value.__enter__.return_value \
                .status_code = 200
            client_cls.return_value.__enter__.return_value.stream.return_value.__enter__.return_value \
                .iter_bytes.return_value = iter([b"x" * 70000])
            quick_check("https://example.com", proxy_url="socks5h://127.0.0.1:1080")

        kwargs = client_cls.call_args.kwargs
        self.assertEqual(kwargs.get("proxies"), {"all://": "socks5h://127.0.0.1:1080"})
        self.assertNotIn("proxy", kwargs)

    def test_import_error_returns_false(self) -> None:
        # Нет SOCKS-транспорта (socksio не установлен) → False, без падения.
        with mock.patch("core.checker.httpx.Client", side_effect=ImportError("No module named 'socksio'")):
            self.assertFalse(
                quick_check("https://example.com", proxy_url="socks5h://127.0.0.1:1080")
            )


# ----------------------------------------------------------------------
# 2. Умный отбор 3–5 разнотипных контрольных доменов
# ----------------------------------------------------------------------
class SelectProbeUrlsTest(unittest.TestCase):
    def test_youtube_profile_gets_exactly_two_reliable_urls(self) -> None:
        # Для YouTube — ровно 2 надёжных URL: корень и стабильная картинка.
        profile = Profile(
            name="YouTube / Браузер",
            domains=["youtube.com", "googlevideo.com", "ytimg.com"],
            check_url="https://www.youtube.com/generate_204",
        )
        urls = select_probe_urls(profile)
        self.assertEqual(
            urls,
            [
                "https://www.youtube.com",
                "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg",
            ],
        )

    def test_youtube_excludes_googlevideo_without_video_path(self) -> None:
        # googlevideo.com без параметров видео отдаёт ошибку/сброс даже при
        # работающем YouTube — в probe-URL попадать не должен.
        profile = Profile(
            name="YouTube",
            domains=["youtube.com", "googlevideo.com", "wide-youtube.l.google.com"],
            check_url="https://www.youtube.com",
        )
        joined = " ".join(select_probe_urls(profile))
        self.assertNotIn("googlevideo.com", joined)
        self.assertNotIn("l.google.com", joined)

    def test_non_youtube_excludes_service_and_wildcard_domains(self) -> None:
        # Для остальных профилей служебные домены и wildcard исключаются.
        profile = Profile(
            name="Сервис",
            domains=[
                "example.com",
                "googlevideo.com",
                "*.l.google.com",
                "r1---sn-abc.googlevideo.com",
            ],
            check_url="https://example.com",
        )
        urls = select_probe_urls(profile)
        joined = " ".join(urls)
        self.assertIn("https://example.com", urls)
        self.assertNotIn("googlevideo.com", joined)
        self.assertNotIn("l.google.com", joined)
        self.assertNotIn("*", joined)

    def test_discord_profile_gets_reliable_probe_urls(self) -> None:
        # Discord-профиль получает только надёжные контрольные URL:
        # медиа/CDN-домены (discord.media, discordactivities.com,
        # discordcdn.com) отдают 520/530/403 на пустой GET / и в probe
        # не включаются.
        profile = Profile(
            name="Discord",
            domains=[
                "discord.com",
                "gateway.discord.gg",
                "cdn.discordapp.com",
                "discord.media",
                "discordactivities.com",
                "discordcdn.com",
            ],
            check_url="https://discord.com/api/v9/gateway",
        )
        urls = select_probe_urls(profile)
        self.assertEqual(
            urls,
            [
                "https://discord.com",
                "https://discord.gg",
                "https://discord.com/api/v9/gateway",
            ],
        )
        joined = " ".join(urls)
        self.assertNotIn("discord.media", joined)
        self.assertNotIn("discordactivities.com", joined)
        self.assertNotIn("discordcdn.com", joined)

    def test_googleapis_is_api_category(self) -> None:
        profile = Profile(
            name="Сервис",
            domains=["example.com", "fonts.googleapis.com"],
            check_url="https://example.com",
        )
        urls = select_probe_urls(profile)
        self.assertIn("https://fonts.googleapis.com", urls)

    def test_minimal_profile_still_returns_urls(self) -> None:
        profile = Profile(name="Минимум", domains=["rutracker.org"], check_url="https://rutracker.org")
        urls = select_probe_urls(profile)
        self.assertGreaterEqual(len(urls), 1)
        self.assertLessEqual(len(urls), 5)

    def test_empty_profile_returns_empty(self) -> None:
        profile = Profile(name="Пустой", domains=[], check_url="")
        self.assertEqual(select_probe_urls(profile), [])


# ----------------------------------------------------------------------
# 3. Быстрая калибровка: успех только если прошли ВСЕ контрольные URL
# ----------------------------------------------------------------------
class QuickCalibrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()
        self.manager = _FakeManager(self.settings)
        self.calibrator = Calibrator(self.store, self.manager)
        self.stages: list[str] = []
        self.profile = self.store.all()[0]
        self.store.set_enabled(self.profile.id, True)
        # Паузы инициализации драйвера в тестах не нужны.
        for name in ("ZAPRET_INIT_DELAY", "BYEDPI_INIT_DELAY"):
            patcher = mock.patch(f"core.calibrator.{name}", 0.0)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _record(self, profile_id: str, text: str) -> None:
        self.stages.append(text)

    def test_all_probes_pass_is_success(self) -> None:
        with mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)
        self.assertTrue(result.success)
        self.assertTrue(any("Быстрая проверка" in s for s in self.stages))
        # Каскад не запускался — движок не перезапускался.
        self.assertEqual(self.manager.starts, 0)

    def test_one_failed_probe_forces_cascade(self) -> None:
        # Один контрольный URL не прошёл → стратегия НЕ засчитывается,
        # прогон уходит в каскад (шаги отключены — завершаются неудачей).
        probes = ["https://a.test", "https://b.test", "https://c.test"]

        def check(url, timeout=1.5):
            return "b.test" not in url

        from core.calibrator import CalibrationResult

        with mock.patch("core.calibrator.select_probe_urls", return_value=probes), \
             mock.patch("core.calibrator.quick_check", side_effect=check), \
             mock.patch.object(Calibrator, "_step1_hostlist",
                               return_value=CalibrationResult(self.profile.id, False, "", "нет")), \
             mock.patch.object(Calibrator, "_step2_dpi",
                               return_value=CalibrationResult(self.profile.id, False, "", "нет")), \
             mock.patch.object(Calibrator, "_step3_tunnel",
                               return_value=CalibrationResult(self.profile.id, False, "", "нет")):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertFalse(result.success)
        self.assertTrue(any("Быстрая проверка" in s for s in self.stages))

    def test_quick_check_uses_probe_timeout(self) -> None:
        # Все проверки контрольных URL выполняются с timeout=1.5.
        from core.calibrator import QUICK_PROBE_TIMEOUT

        seen: list[float] = []

        def check(url, timeout=1.5):
            seen.append(timeout)
            return True

        with mock.patch("core.calibrator.quick_check", side_effect=check):
            self.calibrator.calibrate(self.profile.id, on_stage=self._record)
        self.assertTrue(seen)
        self.assertTrue(all(t == QUICK_PROBE_TIMEOUT for t in seen))


# ----------------------------------------------------------------------
# 4. Глубокая калибровка: живые домены и проверка всех
# ----------------------------------------------------------------------
class DeepCalibrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()
        self.manager = _FakeManager(self.settings)
        self.calibrator = Calibrator(self.store, self.manager)
        self.stages: list[str] = []
        self.profile = Profile(
            name="Тест",
            domains=["good1.example", "dead.example", "good2.example"],
            check_url="https://good1.example",
        )
        self.store.replace_all([self.profile])
        self.store.set_enabled(self.profile.id, True)
        # Паузы инициализации драйвера в тестах не нужны.
        for name in ("ZAPRET_INIT_DELAY", "BYEDPI_INIT_DELAY"):
            patcher = mock.patch(f"core.calibrator.{name}", 0.0)
            patcher.start()
            self.addCleanup(patcher.stop)
        # Детерминизм: mixed-порт sing-box в тестах закрыт (прямая проверка),
        # если тест явно не смоделирует открытый порт.
        patcher = mock.patch("core.calibrator.port_in_use", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _record(self, profile_id: str, text: str) -> None:
        self.stages.append(text)

    def test_dead_domains_filtered_and_all_live_checked(self) -> None:
        # dead.example — мёртвый (нет DNS/TC 443), good1/good2 — живые.
        def alive(host: str, port: int = 443, timeout: float = 1.0) -> bool:
            return host != "dead.example"

        checked: list[str] = []

        def check(url, proxy_url=None, timeout=2.0):
            checked.append(url)
            return True

        with mock.patch("core.calibrator.domain_alive", side_effect=alive), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record, deep=True)

        self.assertTrue(result.success)
        self.assertEqual(result.engine, ENGINE_ZAPRET)
        # Мёртвый домен не проверялся, живые — проверялись.
        self.assertFalse(any("dead.example" in u for u in checked))
        self.assertTrue(any("good1.example" in u for u in checked))
        self.assertTrue(any("good2.example" in u for u in checked))
        # Прогресс отображался в статусе карточки.
        self.assertTrue(any("Глубокая: отбор живых" in s for s in self.stages))
        self.assertTrue(any("Глубокая 1/" in s for s in self.stages))

    def test_one_live_domain_failing_fails_all_strategies(self) -> None:
        # Стратегия засчитывается на 100%, только если пробивает КАЖДЫЙ живой домен.
        # 1 из 2 живых не пробита (50% < 75%) → откат на исходную стратегию.
        def alive(host: str, port: int = 443, timeout: float = 1.0) -> bool:
            return host != "dead.example"

        def check(url, proxy_url=None, timeout=2.0):
            return "good2.example" not in url

        with mock.patch("core.calibrator.domain_alive", side_effect=alive), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record, deep=True)

        self.assertFalse(result.success)
        self.assertIn("ни одна стратегия", result.message)
        self.assertIn("1/2", result.message, "в сообщении должен быть лучший счёт")

    def test_best_candidate_80_percent_is_saved(self) -> None:
        # FIX-1: 8 из 10 живых доменов (80% >= 75%) — лучший кандидат
        # сохраняется как итоговая стратегия, прогон считается успешным.
        domains = [f"d{i}.example" for i in range(10)]
        profile = Profile(name="Десятка", domains=domains, check_url="https://d0.example")
        self.store.replace_all([profile])
        self.store.set_enabled(profile.id, True)

        def check(url, proxy_url=None, timeout=2.0):
            # d8 и d9 не пробивает ни одна стратегия → у всех счёт 8/10.
            return "d8.example" not in url and "d9.example" not in url

        with mock.patch("core.calibrator.domain_alive", return_value=True), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(profile.id, on_stage=self._record, deep=True)

        self.assertTrue(result.success)
        self.assertIn("8/10", result.message)
        self.assertIn("лучшая стратегия", result.message)
        # Лучший кандидат сохранён в хранилище (первый пресет zapret).
        saved = self.store.get(profile.id)
        self.assertEqual(saved.active_engine, ENGINE_ZAPRET)
        self.assertEqual(saved.strategy_args, list(ZAPRET_PRESETS[0][1]))
        # Движок перезапущен под сохранённой лучшей стратегией.
        self.assertGreater(self.manager.starts, 0)

    def test_best_candidate_below_75_percent_rolls_back(self) -> None:
        # FIX-1: 6 из 10 (60% < 75%) — исходная стратегия профиля
        # восстанавливается, прогон завершается неудачей.
        domains = [f"d{i}.example" for i in range(10)]
        profile = Profile(
            name="Откат",
            domains=domains,
            check_url="https://d0.example",
            active_engine=ENGINE_BYEDPI,
            strategy_args=["--custom-original"],
        )
        self.store.replace_all([profile])
        self.store.set_enabled(profile.id, True)

        def check(url, proxy_url=None, timeout=2.0):
            # d6..d9 не пробиваются → у всех стратегий счёт 6/10 = 60%.
            return not any(f"d{i}.example" in url for i in range(6, 10))

        with mock.patch("core.calibrator.domain_alive", return_value=True), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(profile.id, on_stage=self._record, deep=True)

        self.assertFalse(result.success)
        self.assertIn("6/10", result.message)
        # Профиль откатан к исходным полям до цикла.
        saved = self.store.get(profile.id)
        self.assertEqual(saved.active_engine, ENGINE_BYEDPI)
        self.assertEqual(saved.strategy_args, ["--custom-original"])

    def test_batches_of_eight_cover_all_domains(self) -> None:
        # 10 живых доменов → две пачки по 8 и 2; проверены все.
        domains = [f"d{i}.example" for i in range(10)]
        profile = Profile(name="Много", domains=domains, check_url="https://d0.example")
        self.store.replace_all([profile])
        self.store.set_enabled(profile.id, True)

        checked: list[str] = []

        def check(url, proxy_url=None, timeout=2.0):
            checked.append(url)
            return True

        with mock.patch("core.calibrator.domain_alive", return_value=True), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(profile.id, on_stage=self._record, deep=True)

        self.assertTrue(result.success)
        hosts = {url.split("//", 1)[1] for url in checked}
        self.assertEqual(hosts, set(domains))

    def test_no_live_domains_falls_back_to_original_list(self) -> None:
        # FIX: полная блокировка доменов провайдером (0 живых) больше не
        # прерывает глубокую калибровку — стратегии обхода тестируются
        # на исходном списке доменов профиля.
        checked: list[str] = []

        def check(url, proxy_url=None, timeout=2.0):
            checked.append(url)
            return True

        with mock.patch("core.calibrator.domain_alive", return_value=False), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record, deep=True)

        # Прогон не упал с «не найдено ни одного живого домена».
        self.assertNotIn("живого домена", result.message)
        # Стратегии тестировались на исходных доменах профиля.
        hosts = {url.split("//", 1)[1] for url in checked}
        self.assertTrue(hosts & {"good1.example", "good2.example", "dead.example"})
        # Движок перезапускался под тестируемыми стратегиями.
        self.assertGreater(self.manager.starts, 0)
        # Предупреждение отображалось в статусе карточки.
        self.assertTrue(any("живых доменов 0" in s for s in self.stages))

    def test_deep_cancelled_before_start(self) -> None:
        self.calibrator.request_cancel()
        with mock.patch("core.calibrator.domain_alive", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record, deep=True)
        self.assertTrue(result.cancelled)

    def test_hybrid_mode_tested_when_best_below_100_percent(self) -> None:
        """Гибридный режим тестируется, если лучший одиночный результат < 100%."""
        domains = [f"d{i}.example" for i in range(10)]
        profile = Profile(name="Гибрид", domains=domains, check_url="https://d0.example")
        self.store.replace_all([profile])
        self.store.set_enabled(profile.id, True)

        def check(url, proxy_url=None, timeout=2.0):
            # d8 и d9 не пробивает ни одна стратегия → у всех счёт 8/10.
            return "d8.example" not in url and "d9.example" not in url

        with mock.patch("core.calibrator.domain_alive", return_value=True), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(profile.id, on_stage=self._record, deep=True)

        # Проверяем, что гибридный режим был протестирован.
        self.assertTrue(any("гибридный режим" in s.lower() for s in self.stages))
        # В итоге сохраняется лучший одиночный (8/10 >= 75%).
        self.assertTrue(result.success)
        self.assertIn("8/10", result.message)

    def test_hybrid_mode_wins_when_better_than_single(self) -> None:
        """Гибридный режим выигрывает, если пробивает больше доменов."""
        domains = [f"d{i}.example" for i in range(5)]
        profile = Profile(
            name="ГибридПобеда",
            domains=domains,
            check_url="https://d0.example",
            processes=["app.exe"],  # Есть .exe-процессы.
        )
        self.store.replace_all([profile])
        self.store.set_enabled(profile.id, True)

        call_count = [0]

        def check(url, proxy_url=None, timeout=2.0):
            call_count[0] += 1
            # Первые стратегии (одиночные) пробивают 3/5.
            # Гибридный режим (после 12 вызовов) пробивает 4/5.
            if call_count[0] > 60:  # После тестирования всех одиночных стратегий.
                return "d4.example" not in url
            return "d3.example" not in url and "d4.example" not in url

        with mock.patch("core.calibrator.domain_alive", return_value=True), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(profile.id, on_stage=self._record, deep=True)

        # Проверяем, что гибридный режим был протестирован.
        self.assertTrue(any("гибридный режим" in s.lower() for s in self.stages))
        # В итоге сохраняется гибридный режим (4/5 > 3/5).
        saved = self.store.get(profile.id)
        self.assertTrue(saved.hybrid_mode)


# ----------------------------------------------------------------------
# 4Б. FIX (живой тест RuTracker): проверки через mixed-порт sing-box
# ----------------------------------------------------------------------
class MixedPortRoutingTest(unittest.TestCase):
    """Если mixed-порт sing-box (127.0.0.1:10808) открыт, zapret-проверки
    в ``_apply_and_check`` и ``_score_strategy`` идут через него
    (proxy_url=http://127.0.0.1:{mixed_port}), а не напрямую через
    отравленный DNS провайдера."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()
        self.manager = _FakeManager(self.settings)
        self.calibrator = Calibrator(self.store, self.manager)
        self.stages: list[str] = []
        self.profile = Profile(
            name="RuTracker",
            domains=["rutracker.org"],
            check_url="https://rutracker.org",
        )
        self.store.replace_all([self.profile])
        self.store.set_enabled(self.profile.id, True)
        for name in ("ZAPRET_INIT_DELAY", "BYEDPI_INIT_DELAY"):
            patcher = mock.patch(f"core.calibrator.{name}", 0.0)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _record(self, profile_id: str, text: str) -> None:
        self.stages.append(text)

    def test_apply_and_check_routes_via_mixed_port_when_open(self) -> None:
        # Порт открыт → quick_check получает proxy_url mixed-порта.
        seen: list[str | None] = []

        def check(url, proxy_url=None, timeout=2.0):
            seen.append(proxy_url)
            return True

        with mock.patch("core.calibrator.port_in_use", return_value=True), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            ok = self.calibrator._apply_and_check(self.profile.id, timeout=2.0)

        self.assertTrue(ok)
        self.assertTrue(seen)
        self.assertTrue(
            all(p == "http://127.0.0.1:10808" for p in seen),
            f"проверка должна идти через sing-box mixed-порт, получено: {seen}",
        )

    def test_apply_and_check_direct_when_mixed_port_closed(self) -> None:
        # Порт закрыт (sing-box не поднят) → прямая проверка, proxy_url=None.
        seen: list[str | None] = []

        def check(url, proxy_url=None, timeout=2.0):
            seen.append(proxy_url)
            return True

        with mock.patch("core.calibrator.port_in_use", return_value=False), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            ok = self.calibrator._apply_and_check(self.profile.id, timeout=2.0)

        self.assertTrue(ok)
        self.assertTrue(seen)
        self.assertTrue(all(p is None for p in seen))

    def test_deep_score_strategy_routes_via_mixed_port(self) -> None:
        # Глубокая калибровка: _check_domain тоже использует mixed-порт,
        # когда sing-box открыт.
        seen: list[str | None] = []

        def check(url, proxy_url=None, timeout=2.0):
            seen.append(proxy_url)
            return True

        with mock.patch("core.calibrator.port_in_use", return_value=True), \
             mock.patch("core.calibrator.domain_alive", return_value=True), \
             mock.patch("core.calibrator.quick_check", side_effect=check):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record, deep=True)

        self.assertTrue(result.success)
        self.assertTrue(seen)
        self.assertTrue(all(p == "http://127.0.0.1:10808" for p in seen))

    def test_mixed_proxy_url_uses_settings_port(self) -> None:
        # Порт берётся из настроек, а не хардкод.
        self.settings.save(mixed_port=11508)
        with mock.patch("core.calibrator.port_in_use", return_value=True) as in_use:
            url = self.calibrator._mixed_proxy_url()
        self.assertEqual(url, "http://127.0.0.1:11508")
        in_use.assert_called_once_with("127.0.0.1", 11508)


# ----------------------------------------------------------------------
# 5. Калибровка на выключенной карточке (enabled=False)
# ----------------------------------------------------------------------
class DisabledProfileCalibrationTest(unittest.TestCase):
    """Калибровка временно включает профиль: движки должны запускаться."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()
        self.manager = _FakeManager(self.settings)
        self.calibrator = Calibrator(self.store, self.manager)
        self.stages: list[str] = []
        self.profile = Profile(
            name="Выключенный",
            domains=["example.com"],
            check_url="https://example.com",
            enabled=False,
        )
        self.store.replace_all([self.profile])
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

    def test_success_on_disabled_profile_keeps_enabled(self) -> None:
        # Быстрая проверка проходит → профиль остаётся включённым.
        with mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)
        self.assertTrue(result.success)
        saved = self.store.get(self.profile.id)
        self.assertTrue(saved.enabled, "после успеха enabled должен остаться True")

    def test_cascade_starts_engines_for_disabled_profile(self) -> None:
        # На выключенной карточке каскад всё равно должен запускать движки
        # (ProcessManager стартует только enabled-профили).
        seen_enabled: list[bool] = []

        def start(profiles) -> None:
            self.manager.starts += 1
            seen_enabled.extend(p.enabled for p in profiles if p.id == self.profile.id)

        self.manager.start = start  # type: ignore[method-assign]
        with mock.patch("core.calibrator.select_probe_urls", return_value=[]), \
             mock.patch("core.calibrator.quick_check", return_value=True):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertTrue(result.success)
        self.assertGreater(self.manager.starts, 0)
        self.assertTrue(all(seen_enabled), "движки должны запускаться с enabled=True")
        self.assertTrue(self.store.get(self.profile.id).enabled)

    def test_failure_on_disabled_profile_restores_enabled(self) -> None:
        # Провал калибровки → исходное enabled=False возвращается.
        from core.calibrator import CalibrationResult

        with mock.patch("core.calibrator.select_probe_urls", return_value=[]), \
             mock.patch("core.calibrator.quick_check", return_value=False), \
             mock.patch("core.calibrator.check_via_proxy", return_value=False), \
             mock.patch.object(Calibrator, "_step1_hostlist",
                               return_value=CalibrationResult(self.profile.id, False, "", "нет")), \
             mock.patch.object(Calibrator, "_step2_dpi",
                               return_value=CalibrationResult(self.profile.id, False, "", "нет")), \
             mock.patch.object(Calibrator, "_step3_tunnel",
                               return_value=CalibrationResult(self.profile.id, False, "", "нет")):
            result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)

        self.assertFalse(result.success)
        self.assertFalse(
            self.store.get(self.profile.id).enabled,
            "после провала исходное enabled=False должно восстановиться",
        )

    def test_cancel_on_disabled_profile_restores_enabled(self) -> None:
        # Отмена до старта → состояние enabled не меняется.
        self.calibrator.request_cancel()
        result = self.calibrator.calibrate(self.profile.id, on_stage=self._record)
        self.assertTrue(result.cancelled)
        self.assertFalse(self.store.get(self.profile.id).enabled)


# ----------------------------------------------------------------------
# 6. Обновлённые пресеты zapret (фильтры РФ, zapret-discord-youtube)
# ----------------------------------------------------------------------
class ZapretPresetsTest(unittest.TestCase):
    def test_presets_count_and_badseq_autottl_present(self) -> None:
        self.assertGreaterEqual(len(ZAPRET_PRESETS), 5)
        joined = " ".join(arg for _, args in ZAPRET_PRESETS for arg in args)
        self.assertIn("badseq", joined)
        self.assertIn("autottl", joined)

    def test_first_preset_is_fake_fakedsplit_tls(self) -> None:
        name, args = ZAPRET_PRESETS[0]
        self.assertEqual(name, "fake-fakedsplit-tls")
        self.assertIn("--dpi-desync=fake,fakedsplit", args)
        self.assertIn("--dpi-desync-split-pos=1", args)
        self.assertIn("--dpi-desync-fooling=badseq", args)
        self.assertIn("--dpi-desync-fake-tls=tls_clienthello_www_google_com.bin", args)
        self.assertIn("--dpi-desync-repeats=6", args)

    def test_seqovl_pattern_preset_references_quic_bin(self) -> None:
        # Пресет multisplit-seqovl-quic ссылается на quic_initial_www_google_com.bin.
        preset = dict(ZAPRET_PRESETS)["multisplit-seqovl-quic"]
        self.assertIn("--dpi-desync-split-seqovl=2", preset)
        self.assertIn(
            "--dpi-desync-split-seqovl-pattern=quic_initial_www_google_com.bin", preset
        )

    def test_build_command_drops_missing_seqovl_pattern(self) -> None:
        # ProcessManager отбрасывает --dpi-desync-split-seqovl-pattern,
        # если .bin отсутствует в bin/ (иначе winws.exe упадёт).
        from core.process_manager import ProcessManager

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = SettingsStore(root / "settings.json")
            settings.load()
            manager = ProcessManager(root / "bin", root / "hostlists", root / "configs", settings)
            profile = Profile(
                name="Тест",
                domains=["example.com"],
                check_url="https://example.com",
                enabled=True,
                strategy_args=list(dict(ZAPRET_PRESETS)["multisplit-seqovl-quic"]),
            )
            command = manager.build_command([profile])
            self.assertFalse(
                any(a.startswith("--dpi-desync-split-seqovl-pattern=") for a in command),
                "без .bin аргумент seqovl-pattern должен отбрасываться",
            )
            # Сам пресет при этом остаётся в команде без этого аргумента.
            self.assertIn("--dpi-desync=multisplit", command)

            # С .bin аргумент сохраняется.
            (root / "bin").mkdir(parents=True, exist_ok=True)
            (root / "bin" / "quic_initial_www_google_com.bin").write_bytes(b"x")
            command = manager.build_command([profile])
            self.assertIn(
                "--dpi-desync-split-seqovl-pattern=quic_initial_www_google_com.bin", command
            )


# ----------------------------------------------------------------------
# 7. Проверенная стратегия ByeDPI для YouTube и фильтрация .bin-аргументов
# ----------------------------------------------------------------------
class YouTubeByedpiDefaultTest(unittest.TestCase):
    """Предустановленный профиль YouTube: ByeDPI + проверенная комбинация."""

    def test_youtube_default_profile_uses_byedpi_verified_strategy(self) -> None:
        profiles = [p for p in default_profiles() if p.name.startswith("YouTube")]
        self.assertTrue(profiles)
        youtube = profiles[0]
        self.assertEqual(youtube.active_engine, ENGINE_BYEDPI)
        self.assertEqual(youtube.strategy_args, list(YOUTUBE_STRATEGY))
        # Первый пресет ByeDPI — та же проверенная комбинация.
        self.assertEqual(BYEDPI_PRESETS[0][0], "byedpi-youtube-mobile")
        self.assertEqual(tuple(BYEDPI_PRESETS[0][1]), YOUTUBE_STRATEGY)
        # Полный набор доменов YouTube на месте.
        for domain in ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
                       "ggpht.com", "l.google.com", "play.google.com",
                       "googleusercontent.com", "googleapis.com"):
            self.assertIn(domain, youtube.domains)
            self.assertIn(domain, YOUTUBE_DOMAINS)

    def test_strategy_args_drop_missing_bin_files(self) -> None:
        # _strategy_args отбрасывает --dpi-desync-fake-discord/stun/quic и
        # split-seqovl-pattern при отсутствии .bin в bin/ (юнит-тесты без
        # файлов в bin/ не должны ронять сборку команды).
        from core.process_manager import ProcessManager

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = SettingsStore(root / "settings.json")
            settings.load()
            manager = ProcessManager(root / "bin", root / "hostlists", root / "configs", settings)
            profile = Profile(
                name="Тест",
                domains=["example.com"],
                check_url="https://example.com",
                enabled=True,
                active_engine=ENGINE_ZAPRET,
                strategy_args=[
                    "--dpi-desync=fake",
                    "--dpi-desync-fake-discord=quic_initial_www_google_com.bin",
                    "--dpi-desync-fake-stun=quic_initial_www_google_com.bin",
                    "--dpi-desync-fake-quic=quic_initial_www_google_com.bin",
                    "--dpi-desync-split-seqovl-pattern=quic_initial_www_google_com.bin",
                ],
            )
            command = manager.build_command([profile])
            for prefix in ("--dpi-desync-fake-discord=", "--dpi-desync-fake-stun=",
                           "--dpi-desync-fake-quic=", "--dpi-desync-split-seqovl-pattern="):
                self.assertFalse(
                    any(a.startswith(prefix) for a in command),
                    f"без .bin аргумент {prefix}* должен отбрасываться",
                )
            self.assertIn("--dpi-desync=fake", command)

            # С .bin аргументы сохраняются.
            (root / "bin").mkdir(parents=True, exist_ok=True)
            (root / "bin" / "quic_initial_www_google_com.bin").write_bytes(b"x")
            command = manager.build_command([profile])
            self.assertIn("--dpi-desync-fake-discord=quic_initial_www_google_com.bin", command)
            self.assertIn("--dpi-desync-fake-stun=quic_initial_www_google_com.bin", command)
            self.assertIn("--dpi-desync-fake-quic=quic_initial_www_google_com.bin", command)


if __name__ == "__main__":
    unittest.main()