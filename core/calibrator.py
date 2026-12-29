"""Каскадная калибровка профиля: три шага до рабочего обхода DPI.

Шаг 1 (Hostlist)   — базовая стратегия zapret + домены профиля, таймаут 2 с.
Шаг 2 (Подбор DPI) — перебор проверенных пресетов winws.exe и ciadpi.exe;
                     успех сохраняется в profiles.json (движок + стратегия).
Шаг 3 (Туннель)    — перевод профиля на sing-box (DoH / резервный outbound).

Калибровка всегда выполняется в фоновом потоке и поддерживает отмену:
``Calibrator.cancel`` — ``threading.Event``, который проверяется перед
каждым шагом и перед каждым пресетом.

Этап 4Б-2 — два режима :meth:`Calibrator.calibrate`:

* **Быстрый** (``deep=False``, по умолчанию): параллельно проверяются
  3–5 разнотипных контрольных URL из :func:`select_probe_urls`; стратегия
  засчитывается только если прошли **все** (``all()``). Иначе — каскад.
* **Глубокий** (``deep=True``): сначала за ~1 с отсеиваются «мёртвые»
  домены профиля (нет DNS-ответа или нет ответа на TCP 443), затем
  стратегии тестируются по **всем живым доменам** пачками по 8 доменов
  параллельно. Стратегия, пробившая каждый живой домен, сохраняется
  немедленно; иначе выбирается лучший кандидат, пробивший ≥ 75% живых
  доменов (иначе профиль откатывается к исходной стратегии).
"""

from __future__ import annotations

import json
import logging
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

import httpx

from .checker import check_via_proxy, quick_check
from .free_nodes import (
    fetch_and_cache_nodes,
    load_verified_nodes,
    pick_fastest_nodes,
    prune_dead_nodes,
    save_verified_nodes,
)
from .process_manager import (
    CREATE_NO_WINDOW,
    EngineError,
    ProcessManager,
    _terminate,
    is_telegram_profile,
    port_in_use,
)
from .profiles import (
    BYEDPI_PRESETS,
    DEFAULT_STRATEGY,
    ENGINE_BYEDPI,
    ENGINE_SINGBOX,
    ENGINE_ZAPRET,
    ZAPRET_PRESETS,
    Profile,
    ProfileStore,
)
from .settings import parse_fallback_url
from .singbox import FALLBACK_TAG, allocate_port

log = logging.getLogger("netorchestrator.calibrator")

STEP_HOSTLIST = "Шаг 1/3: Hostlist"
STEP_DPI = "Шаг 2/3: Подбор DPI"
STEP_TUNNEL = "Шаг 3/3: Туннель"
STEP_CHECKING = "Проверка..."
STEP_CANCELLED = "Калибровка отменена"

#: Таймауты проверок, секунд.
LAZY_TIMEOUT = 0.5
STEP_TIMEOUT = 2.0
#: Таймаут быстрой проверки контрольных URL (Этап 4Б-2).
QUICK_PROBE_TIMEOUT = 1.5
#: Бюджет отбора «живых» доменов в глубоком режиме, секунд.
DEEP_LIVE_TIMEOUT = 1.0
#: Размер пачки доменов в глубоком режиме.
DEEP_BATCH_SIZE = 8
#: Пауза после ``manager.start()``: winws.exe + WinDivert64.sys должны
#: успеть инициализировать перехват пакетов до первой HTTP-проверки.
ZAPRET_INIT_DELAY = 0.6
#: Пауза инициализации для ciadpi.exe (поднимается быстрее winws).
BYEDPI_INIT_DELAY = 0.3

#: Сколько лучших бесплатных узлов пробовать через sing-box на Шаге 3.
#: 10000 = фактически весь пул из free_nodes.json без обрезки.
FREE_NODE_CANDIDATES = 10000
#: Таймаут TCP-пинга одного бесплатного узла, секунд.
FREE_NODE_PING_TIMEOUT = 1.2
#: Таймаут HTTP-проверки одного узла через generate_204, секунд.
#: Отличается от STEP_TIMEOUT: по значению таймаута _apply_and_check
#: различает probe-проверку автопула и проверку Шага 3 с пользовательским
#: сервером (см. _probe_via_mixed_proxy).
#: 3.5 с — при одновременном запуске 20 процессов sing-box.exe реальные
#: зарубежные узлы с пингом 120–180 мс гарантированно успевают завершить
#: TLS/VMess рукопожатие и не отбрасываются ложным таймаутом.
FALLBACK_CHECK_TIMEOUT = 3.5
#: Размер пачки параллельного батч-теста узлов Шага 3: по одному лёгкому
#: временному sing-box на узел, все узлы пачки проверяются одновременно.
#: Как только в пачке найден хотя бы один рабочий узел — подбор
#: завершается немедленно (самый быстрый из найденных подключается).
FREE_NODE_BATCH_SIZE = 25
#: Диапазон портов временных sing-box батч-теста Шага 3. Не пересекается
#: с mixed-портом (10808) и диапазоном локальных портов ByeDPI (10810-10899).
PROBE_PORT_START = 21810
PROBE_PORT_END = 21879
#: Таймаут подъёма временного sing-box (ожидание inbound-порта), секунд.
PROBE_START_TIMEOUT = 3.0


def _requires_tunnel_only(profile: Profile) -> bool:
    """Профилю нужен только туннель (Шаг 3) — DPI-шаги бессмысленны.

    Telegram режется DPI на уровне MTProxy/дата-центров: ни zapret, ни
    ByeDPI не дают стабильного результата, поэтому Шаги 1–2 пропускаются,
    а профиль сразу уходит на sing-box (Шаг 3). Признаки: ``profile.id ==
    "telegram"`` либо ipset ``telegram_dc`` в профиле (поле может
    отсутствовать у старых версий profiles.json).
    """
    if getattr(profile, "id", "") == "telegram":
        return True
    ipsets = getattr(profile, "ipsets", None) or ()
    try:
        return "telegram_dc" in ipsets
    except TypeError:
        return False


def _port_listening(port: int, timeout: float = 0.15) -> bool:
    """На ``127.0.0.1:<port>`` кто-то слушает (быстрый TCP-connect).

    В отличие от ``is_port_free`` не биндит порт сам — не создаёт гонку
    с временным sing-box, который в этот момент поднимает свой inbound.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex(("127.0.0.1", port)) == 0


#: Тип колбэка отображения этапа: (profile_id, текст).
StageReporter = Callable[[str, str], None]

#: Маркеры API/Auth-доменов при отборе контрольных URL.
API_HOST_MARKERS = ("api.", "auth.", "gateway.", "googleapis.com")
#: Маркеры CDN/медиа-доменов при отборе контрольных URL.
CDN_HOST_MARKERS = ("cdn", "static", "media", "video", "img", "assets")
#: Стабильная картинка YouTube для проверки CDN-категории.
YOUTUBE_CDN_URL = "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg"
#: Надёжные контрольные URL для YouTube-профилей (ровно два).
#: ``googlevideo.com`` без пути конкретного видео отдаёт ошибку/сброс
#: даже при работающем YouTube, поэтому в probe не включается.
YOUTUBE_PROBE_URLS: tuple[str, ...] = (
    "https://www.youtube.com",
    YOUTUBE_CDN_URL,
)
#: Надёжные контрольные URL для Discord-профилей. Медиа/CDN-домены
#: (``discord.media``, ``discordactivities.com``, ``discordcdn.com``)
#: отдают 520/530/403 на пустой ``GET /`` даже при работающем Discord,
#: поэтому в probe не включаются.
DISCORD_PROBE_URLS: tuple[str, ...] = (
    "https://discord.com",
    "https://discord.gg",
    "https://discord.com/api/v9/gateway",
)
#: Контрольные URL Telegram для Шага 3. Узел считается живым, если ответил
#: **хотя бы один** из ключевых URL — ``api.telegram.org`` **или** ``t.me``
#: (см. :meth:`Calibrator._check_probe_urls`). ``web.telegram.org`` входит в
#: список для полноты, но в решении не участвует: он часто отвечает медленно
#: и не должен отбрасывать рабочий узел.
TELEGRAM_PROBE_URLS: tuple[str, ...] = (
    "https://api.telegram.org",
    "https://web.telegram.org",
    "https://t.me",
)
#: Ключевой якорь Telegram: один из двух URL, достаточных для живого узла
#: (вместе с ``https://t.me`` — принцип «или», а не «и»).
TELEGRAM_REQUIRED_URL = "https://api.telegram.org"
#: Устаревшее имя альтернативных URL; логика проверки больше на них не
#: опирается (достаточно ``api.telegram.org`` ИЛИ ``t.me``).
TELEGRAM_ALT_URLS: tuple[str, ...] = ("https://t.me", "https://web.telegram.org")
#: Дата-центр Telegram: обязательная проверка доступности на шаге 3.
#: HTTP-запрос к ``https://149.154.167.50:443/`` через SOCKS5-туннель:
#: любой ответ сервера (даже 4xx) означает, что туннель до Telegram жив.
TELEGRAM_DC_IP = "149.154.167.50"
TELEGRAM_DC_PORT = 443
#: Служебные/технические домены, исключаемые из probe-URL не-YouTube
#: профилей: без параметров видео они неинформативны, а wildcard-домены
#: (``*.l.google.com``) вообще не являются хостами.
SERVICE_HOST_MARKERS: tuple[str, ...] = ("googlevideo.com",)
SERVICE_HOST_SUFFIXES: tuple[str, ...] = (".l.google.com",)


def check_telegram_dc(proxy_url: str, timeout: float = FALLBACK_CHECK_TIMEOUT) -> bool:
    """Проверка дата-центра Telegram ``149.154.167.50:443`` через SOCKS5+TLS.

    Устанавливает TCP-соединение через локальный SOCKS5-прокси к
    ``TELEGRAM_DC_IP:TELEGRAM_DC_PORT`` и выполняет чистое TLS-рукопожатие
    без отправки HTTP GET (так как DC Telegram — бинарный MTProto-шлюз).
    """
    from urllib.parse import urlparse

    if not proxy_url:
        return False
    parsed = urlparse(proxy_url)
    proxy_host = parsed.hostname or "127.0.0.1"
    proxy_port = parsed.port
    if not proxy_port:
        return False

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            # SOCKS5 greeting (no authentication: 0x05, 0x01, 0x00)
            raw_sock.sendall(b"\x05\x01\x00")
            greeting = raw_sock.recv(2)
            if greeting != b"\x05\x00":
                return False

            # SOCKS5 CONNECT IPv4 (0x05, 0x01, 0x00, 0x01 + 4 байта IP + 2 байта порта)
            ip_bytes = socket.inet_aton(TELEGRAM_DC_IP)
            port_bytes = int(TELEGRAM_DC_PORT).to_bytes(2, "big")
            raw_sock.sendall(b"\x05\x01\x00\x01" + ip_bytes + port_bytes)

            reply = raw_sock.recv(10)
            if len(reply) < 2 or reply[0] != 0x05 or reply[1] != 0x00:
                return False

            with ctx.wrap_socket(raw_sock, server_hostname=TELEGRAM_DC_IP) as tls_sock:
                return tls_sock.cipher() is not None
    except (OSError, ssl.SSLError, ValueError) as exc:
        log.debug("check_telegram_dc(%s): %s", proxy_url, exc)
        return False


# ----------------------------------------------------------------------
# Этап 4Б-2: умный отбор контрольных URL
# ----------------------------------------------------------------------
def _host_from(url_or_domain: str) -> str:
    """Хост из URL или голого домена (без схемы, пути и порта)."""
    value = (url_or_domain or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        value = urlparse(value).hostname or ""
    else:
        value = value.split("/")[0]
    return value.split(":")[0].strip(".")


def _base_domain(host: str) -> str:
    """Базовый домен: две последние метки (``a.b.example.com`` → ``example.com``)."""
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_service_host(host: str) -> bool:
    """Служебный/технический домен или wildcard — не годится для probe."""
    if "*" in host:
        return True
    if any(host == marker or host.endswith("." + marker) for marker in SERVICE_HOST_MARKERS):
        return True
    return any(host.endswith(suffix) for suffix in SERVICE_HOST_SUFFIXES)


def select_probe_urls(profile: Profile) -> list[str]:
    """3–5 разнотипных контрольных URL профиля (Этап 4Б-2).

    Для YouTube-профилей возвращается ровно два надёжных URL:
    ``https://www.youtube.com`` и стабильная картинка ``i.ytimg.com``
    (технические домены вроде ``googlevideo.com`` без пути видео
    отдают ошибку даже при работающем YouTube).

    Для остальных профилей категории:

    1. Главный корневой домен (фронтенд — самый короткий базовый домен
       среди хостов, не относящихся к API/CDN).
    2. API / Auth домен (``api.``, ``auth.``, ``gateway.``, ``googleapis.com``).
    3. CDN / медиа домен (``cdn``, ``static``, ``media``, ``video``, ``img``,
       ``assets``).
    4. До 2 дополнительных уникальных доменов, если ключевых категорий меньше 3.

    Wildcard- и служебные домены (``*.l.google.com``, ``googlevideo.com``)
    исключаются на всех этапах отбора.
    """
    hosts: list[str] = []
    for item in [profile.check_url, *profile.domains]:
        host = _host_from(item)
        if host and host not in hosts:
            hosts.append(host)
    if not hosts:
        return []

    # YouTube: ровно два надёжных URL, без технических доменов.
    is_youtube = any("youtube" in h or "ytimg" in h for h in hosts)
    if is_youtube:
        return list(YOUTUBE_PROBE_URLS)

    # Discord: только надёжные URL — медиа/CDN-домены отдают 520/530/403
    # на пустой GET / и давали бы ложный провал проверки.
    is_discord = any("discord" in h for h in hosts)
    if is_discord:
        return list(DISCORD_PROBE_URLS)

    # Telegram: проверка по всем ключевым доменам — api.telegram.org
    # обязателен, web.telegram.org и t.me подтверждают живой туннель.
    is_telegram = any("telegram" in h or h == "t.me" for h in hosts)
    if is_telegram:
        return list(TELEGRAM_PROBE_URLS)

    # Остальные профили: отбрасываем wildcard и служебные домены.
    hosts = [h for h in hosts if not _is_service_host(h)]
    if not hosts:
        return []

    urls: list[str] = []
    used_hosts: set[str] = set()

    def add(url: str, host: str | None = None) -> None:
        if url and url not in urls:
            urls.append(url)
        if host:
            used_hosts.add(host)

    def is_api(host: str) -> bool:
        return any(marker in host for marker in API_HOST_MARKERS)

    def is_cdn(host: str) -> bool:
        return any(marker in host for marker in CDN_HOST_MARKERS)

    categories = 0

    # 1. Корневой фронтенд-домен: самый короткий базовый домен среди
    #    хостов, не являющихся API/CDN (иначе — общий минимум).
    frontend_hosts = [h for h in hosts if not is_api(h) and not is_cdn(h)] or hosts
    root = min(frontend_hosts, key=lambda h: (len(_base_domain(h)), len(h), h))
    add(f"https://{root}", root)
    categories += 1

    # 2. API / Auth домен.
    for host in hosts:
        if is_api(host):
            add(f"https://{host}", host)
            categories += 1
            break

    # 3. CDN / медиа домен.
    for host in hosts:
        if is_cdn(host):
            add(f"https://{host}", host)
            categories += 1
            break

    # 4. Дополнительные уникальные домены, если категорий меньше 3.
    if categories < 3:
        for host in hosts:
            if len(urls) >= 5:
                break
            if host not in used_hosts:
                add(f"https://{host}", host)

    return urls[:5]


def domain_alive(host: str, port: int = 443, timeout: float = DEEP_LIVE_TIMEOUT) -> bool:
    """Есть ли у домена DNS-ответ и отвечает ли TCP-порт (без TLS-рукопожатия)."""
    if not host:
        return False
    try:
        socket.getaddrinfo(host, port)
    except socket.gaierror:
        log.debug("domain_alive(%s): нет DNS-ответа", host)
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError as exc:
        log.debug("domain_alive(%s): TCP %d недоступен — %s", host, port, exc)
        return False


@dataclass
class CalibrationResult:
    profile_id: str
    success: bool
    engine: str
    message: str
    cancelled: bool = False


class Calibrator:
    """Прогоняет три шага калибровки. Вызывается только из фонового потока."""

    def __init__(
        self,
        store: ProfileStore,
        manager: ProcessManager,
        on_stage: StageReporter | None = None,
        configs_dir: Path | None = None,
    ) -> None:
        self._store = store
        self._manager = manager
        self._on_stage = on_stage or (lambda profile_id, text: None)
        self._lock = threading.RLock()
        #: Отмена текущего (или будущего) прогона. Проверяется на каждом шаге.
        self.cancel = threading.Event()
        #: Каталог configs/ — для кэша configs/free_nodes.json (Шаг 3 автопул).
        self._configs_dir = Path(configs_dir) if configs_dir is not None else None

    # ------------------------------------------------------------------
    # Отмена
    # ------------------------------------------------------------------
    def request_cancel(self) -> None:
        """Просит ближайший фоновый поток остановиться на первой же проверке."""
        self.cancel.set()

    def reset_cancel(self) -> None:
        """Сбрасывает флаг отмены перед **новым** прогоном.

        Вызывает вызывающая сторона (UI) перед постановкой задачи в пул, а
        не сам :meth:`calibrate` — иначе отмена, запрошенная во время
        ожидания в очереди, затиралась бы уже после постановки задачи.
        """
        self.cancel.clear()

    @property
    def is_cancelled(self) -> bool:
        return self.cancel.is_set()

    # ------------------------------------------------------------------
    def calibrate(
        self,
        profile_id: str,
        on_stage: StageReporter | None = None,
        deep: bool = False,
    ) -> CalibrationResult:
        """Прогоняет калибровку в выбранном режиме.

        ``on_stage(profile_id, text)`` вызывается из фонового потока —
        UI сам маршаллит это в свой поток (сигнал Qt).

        Быстрый режим (``deep=False``): параллельная проверка всех
        контрольных URL из :func:`select_probe_urls`; стратегия
        засчитывается только если прошли **все**. Иначе — каскад
        «Hostlist → DPI → Туннель».

        Глубокий режим (``deep=True``): отбор живых доменов профиля и
        тест стратегий по каждому живому домену (пачками по 8).

        Флаг отмены здесь **не** сбрасывается: если его выставили, пока
        задача ждала в очереди, прогон сразу завершится отменённым.
        """
        report = on_stage or self._on_stage
        report(profile_id, "Запускаю калибровку и проверку доменов…")

        with self._lock:
            profile = self._store.get(profile_id)
            if profile is None:
                return CalibrationResult(profile_id, False, "", "Профиль не найден")

            if self.cancel.is_set():
                return self._cancelled(profile_id)

            # Калибровка на выключенной карточке: временно включаем профиль,
            # иначе ProcessManager не поднимет движки и проверять нечего.
            # При успехе оставляем enabled=True, при провале/отмене —
            # возвращаем исходное состояние.
            was_enabled = profile.enabled
            if not was_enabled:
                self._store.set_enabled(profile_id, True)

        def finish(result: CalibrationResult) -> CalibrationResult:
            if not result.success and not was_enabled:
                self._store.set_enabled(profile_id, was_enabled)
            return result

        if deep:
            return finish(self._deep_calibrate(profile, report))

        # Telegram: DPI-методы (Шаги 1–2) бессмысленны — сразу туннель.
        if _requires_tunnel_only(profile):
            return finish(self._step3_tunnel_only(profile, report))

        # Гибридный режим: профиль помечен hybrid_mode=True — сначала
        # проверяем комбинацию ByeDPI (TCP/HTTPS) + Zapret (UDP/QUIC).
        # При неудаче прогон продолжается стандартными шагами
        # (Hostlist → DPI → Туннель).
        if profile.hybrid_mode:
            hybrid_result = self._check_hybrid(profile, report)
            if hybrid_result is not None:
                return finish(hybrid_result)
            if self.cancel.is_set():
                return finish(self._cancelled(profile_id))

        # Быстрый режим: стратегия засчитывается, только если все
        # контрольные URL прошли проверку.
        probes = select_probe_urls(profile)
        if probes and self._quick_probe_check(profile, probes, report):
            report(profile.id, "Быстрая проверка: все контрольные URL прошли")
            return finish(CalibrationResult(
                profile.id,
                True,
                profile.active_engine,
                "Сохранённая стратегия работает на всех контрольных URL",
            ))

        if self.cancel.is_set():
            return finish(self._cancelled(profile_id))

        result = self._step1_hostlist(profile, report)
        if self.cancel.is_set():
            return finish(self._cancelled(profile_id))
        if result.success:
            return finish(result)

        result = self._step2_dpi(profile, report)
        if self.cancel.is_set():
            return finish(self._cancelled(profile_id))
        if result.success:
            return finish(result)

        return finish(self._step3_tunnel(profile, report))

    # ------------------------------------------------------------------
    # Гибридный режим — ByeDPI (TCP/HTTPS) + Zapret (UDP/QUIC)
    # ------------------------------------------------------------------
    def _check_hybrid(self, profile: Profile, report: StageReporter) -> CalibrationResult | None:
        """Проверяет гибридный режим для профиля с ``hybrid_mode=True``.

        Движок переключается на ByeDPI с текущей стратегией профиля, цель
        проверяется через локальный порт ByeDPI (или mixed-порт sing-box).
        Возвращает успешный результат либо ``None`` — гибрид не сработал и
        прогон продолжается стандартными шагами.
        """
        report(profile.id, "Гибридный режим: ByeDPI + Zapret UDP/QUIC…")
        self._store.update(profile.id, active_engine=ENGINE_BYEDPI, hybrid_mode=True)
        if self._apply_and_check(profile.id, timeout=STEP_TIMEOUT, via_proxy=True):
            report(profile.id, "Гибридный режим успешен")
            return CalibrationResult(
                profile.id,
                True,
                ENGINE_BYEDPI,
                "Гибридный режим: ByeDPI + Zapret UDP/QUIC",
            )
        return None

    # ------------------------------------------------------------------
    # Быстрый режим — параллельная проверка контрольных URL (Этап 4Б-2)
    # ------------------------------------------------------------------
    def _quick_probe_check(self, profile: Profile, probes: list[str], report: StageReporter) -> bool:
        """Проверяет все контрольные URL параллельно; успех только при ``all()``."""
        report(profile.id, f"Быстрая проверка: {len(probes)} контрольных URL")
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(quick_check, url, timeout=QUICK_PROBE_TIMEOUT)
                for url in probes
            ]
            results: list[bool] = []
            for future in as_completed(futures):
                if self.cancel.is_set():
                    # Отменяем все незавершённые задачи пула перед выходом.
                    for pending in futures:
                        pending.cancel()
                    return False
                try:
                    results.append(bool(future.result()))
                except Exception as exc:  # noqa: BLE001 - проверка не должна ронять прогон
                    log.debug("Быстрая проверка %s: ошибка — %s", profile.id, exc)
                    for pending in futures:
                        pending.cancel()
                    return False
        return bool(results) and all(results)

    # ------------------------------------------------------------------
    # Глубокий режим — живые домены и стратегии по каждому (Этап 4Б-2)
    # ------------------------------------------------------------------
    def _deep_calibrate(self, profile: Profile, report: StageReporter) -> CalibrationResult:
        # Telegram: глубокий перебор zapret/ByeDPI-пресетов тоже пропускается —
        # сразу Шаги 3 (туннель), без бесполезной проверки DPI-методов.
        if _requires_tunnel_only(profile):
            return self._step3_tunnel_only(profile, report)

        report(profile.id, "Запускаю калибровку и проверку доменов…")
        report(profile.id, "Глубокая: отбор живых…")
        hosts = self._profile_hosts(profile)
        live = self._filter_live_hosts(profile.id, hosts, report)
        if self.cancel.is_set():
            return self._cancelled(profile.id)

        if not live:
            log.warning(
                "Глубокая калибровка %s: ни один домен не ответил напрямую — "
                "возможна полная блокировка провайдером; тестирую стратегии обхода "
                "на исходном списке доменов",
                profile.id,
            )
            report(
                profile.id,
                "Глубокая: живых доменов 0 — тестирую стратегии обхода на исходном списке",
            )
            # Все домены заблокированы провайдером: не прерываем калибровку,
            # а тестируем стратегии обхода на исходном списке (лимит DEEP_BATCH_SIZE*2).
            live = hosts[: DEEP_BATCH_SIZE * 2]

        strategies: list[tuple[str, str, tuple[str, ...]]] = [
            (ENGINE_ZAPRET, name, args) for name, args in ZAPRET_PRESETS
        ] + [
            (ENGINE_BYEDPI, name, args) for name, args in BYEDPI_PRESETS
        ]

        # Исходное состояние профиля до цикла — для отката, если ни одна
        # стратегия не наберёт ≥ 75% живых доменов.
        original_engine = profile.active_engine
        original_args = list(profile.strategy_args)
        #: Лучший кандидат: (пробито доменов, движок, имя пресета, аргументы).
        best: tuple[int, str, str, tuple[str, ...]] | None = None

        for index, (engine, name, args) in enumerate(strategies, 1):
            if self.cancel.is_set():
                return self._cancelled(profile.id)
            report(profile.id, f"Глубокая {index}/{len(strategies)}: {len(live)} доменов")
            self._store.update(profile.id, active_engine=engine, strategy_args=list(args))
            try:
                self._manager.start(self._store.all())
            except EngineError as exc:
                log.warning("Глубокая калибровка %s: движок не запущен — %s", profile.id, exc)
                continue
            if self.cancel.is_set():
                return self._cancelled(profile.id)
            # Драйвер должен успеть поднять перехват до проверок.
            self._wait_driver_init(engine)
            # Профиль перечитываем: менеджер мог выдать локальный порт.
            current = self._store.get(profile.id) or profile
            passed = self._score_strategy(current, live)
            if self.cancel.is_set():
                return self._cancelled(profile.id)
            if best is None or passed > best[0]:
                best = (passed, engine, name, args)
            if passed == len(live):
                report(profile.id, f"Глубокая калибровка успешна: {engine}/{name}")
                return CalibrationResult(
                    profile.id,
                    True,
                    engine,
                    f"Глубокая калибровка: {engine}/{name} пробивает все {len(live)} доменов",
                )

        # Гибридный режим: если лучший одиночный результат < 100% (или у профиля
        # есть processes), протестируем комбинацию ByeDPI + Zapret UDP/QUIC.
        # Тестируется ДО сохранения лучшего кандидата: гибрид может оказаться
        # лучше, а если не лучше — прогон продолжается с лучшим одиночным.
        if best is not None and (best[0] < len(live) or profile.processes):
            report(profile.id, "Глубокая: тестирую гибридный режим (ByeDPI + Zapret UDP/QUIC)…")
            # Берём лучший пресет ByeDPI из результатов (если он был).
            best_byedpi = None
            for passed, engine, name, args in [best] if best else []:
                if engine == ENGINE_BYEDPI:
                    best_byedpi = (name, args)
                    break
            # Если лучший кандидат не ByeDPI — берём первый пресет ByeDPI.
            if best_byedpi is None:
                best_byedpi = (BYEDPI_PRESETS[0][0], BYEDPI_PRESETS[0][1])
            
            byedpi_name, byedpi_args = best_byedpi
            self._store.update(
                profile.id,
                active_engine=ENGINE_BYEDPI,
                strategy_args=list(byedpi_args),
                hybrid_mode=True,
            )
            try:
                self._manager.start(self._store.all())
            except EngineError as exc:
                log.warning("Глубокая калибровка %s: гибридный режим не запущен — %s", profile.id, exc)
            else:
                if self.cancel.is_set():
                    return self._cancelled(profile.id)
                self._wait_driver_init(ENGINE_BYEDPI)
                current = self._store.get(profile.id) or profile
                hybrid_passed = self._score_strategy(current, live)
                if self.cancel.is_set():
                    return self._cancelled(profile.id)
                # Если гибридный режим пробивает больше доменов или равен лучшему
                # одиночному при наличии .exe-процессов — сохраняем его как выигрышную стратегию.
                if hybrid_passed > best[0] or (hybrid_passed == best[0] and profile.processes):
                    report(profile.id, f"Глубокая калибровка успешна: гибридный режим ({hybrid_passed}/{len(live)} доменов)")
                    message = (
                        f"Глубокая: гибридный режим (ByeDPI + Zapret UDP/QUIC) "
                        f"({hybrid_passed}/{len(live)} доменов)"
                    )
                    return CalibrationResult(profile.id, True, ENGINE_BYEDPI, message)
                # Гибридный не лучше — откатываемся к лучшему одиночному.
                self._store.update(profile.id, hybrid_mode=False)

        # 100% не достигнуто: сохраняем лучшего кандидата, если он пробил
        # хотя бы 75% живых доменов, иначе откатываем исходную стратегию.
        if best is not None and best[0] / len(live) >= 0.75:
            passed, engine, name, args = best
            self._store.update(profile.id, active_engine=engine, strategy_args=list(args))
            try:
                self._manager.start(self._store.all())
            except EngineError as exc:
                log.warning("Глубокая калибровка %s: лучший кандидат не запущен — %s", profile.id, exc)
            message = (
                f"Глубокая: лучшая стратегия {engine}/{name} "
                f"({passed}/{len(live)} доменов)"
            )
            report(profile.id, message)
            return CalibrationResult(profile.id, True, engine, message)

        self._store.update(
            profile.id, active_engine=original_engine, strategy_args=original_args
        )
        best_score = f"{best[0]}/{len(live)}" if best else f"0/{len(live)}"
        message = (
            f"Глубокая калибровка: ни одна стратегия не набрала 75% живых доменов "
            f"(лучший счёт {best_score})"
        )
        report(profile.id, message)
        return CalibrationResult(profile.id, False, original_engine, message)

    @staticmethod
    def _profile_hosts(profile: Profile) -> list[str]:
        """Уникальные хосты профиля: домены + хост контрольного URL."""
        hosts: list[str] = []
        for item in [*profile.domains, profile.check_url]:
            host = _host_from(item)
            if host and host not in hosts:
                hosts.append(host)
        return hosts

    def _filter_live_hosts(
        self, profile_id: str, hosts: list[str], report: StageReporter
    ) -> list[str]:
        """За ~1 с параллельно отсеивает домены без DNS-ответа или TCP 443."""
        if not hosts:
            return []
        alive: list[str] = []
        with ThreadPoolExecutor(max_workers=min(8, len(hosts))) as executor:
            futures = {executor.submit(domain_alive, host): host for host in hosts}
            done, not_done = wait(futures, timeout=DEEP_LIVE_TIMEOUT)
            for future in not_done:
                future.cancel()
            alive = [futures[future] for future in done if future.result()]
        report(
            profile_id,
            f"Глубокая: живых доменов {len(alive)}/{len(hosts)}",
        )
        return alive

    def _score_strategy(self, profile: Profile, hosts: list[str]) -> int:
        """Сколько живых доменов пробивает текущая стратегия (пачками по 8).

        В отличие от бинарной проверки, все пачки проходятся до конца —
        счётчик нужен механизму «лучший кандидат ≥ 75%». Отмена
        проверяется перед каждой пачкой; незавершённые задачи пула
        отменяются.
        """
        passed = 0
        for start in range(0, len(hosts), DEEP_BATCH_SIZE):
            if self.cancel.is_set():
                break
            batch = hosts[start : start + DEEP_BATCH_SIZE]
            with ThreadPoolExecutor(max_workers=min(DEEP_BATCH_SIZE, len(batch))) as executor:
                futures = [
                    executor.submit(self._check_domain, profile, host) for host in batch
                ]
                for future in as_completed(futures):
                    if self.cancel.is_set():
                        for pending in futures:
                            pending.cancel()
                        return passed
                    try:
                        if future.result():
                            passed += 1
                    except Exception as exc:  # noqa: BLE001 - домен не должен ронять прогон
                        log.debug("Глубокая проверка %s: ошибка — %s", profile.id, exc)
        return passed

    def _check_domain(self, profile: Profile, host: str) -> bool:
        url = f"https://{host}"
        if profile.active_engine == ENGINE_BYEDPI and profile.local_port:
            return check_via_proxy(url, "127.0.0.1", profile.local_port, timeout=STEP_TIMEOUT)
        # FIX (живой тест RuTracker): если mixed-порт sing-box открыт,
        # проверка идёт через него — DNS резолвится чистым DoH (1.1.1.1)
        # внутри sing-box, а не отравленным DNS провайдера.
        return quick_check(url, proxy_url=self._mixed_proxy_url(), timeout=STEP_TIMEOUT)

    def _mixed_proxy_url(self) -> str | None:
        """URL локального mixed-прокси sing-box, если его порт открыт.

        sing-box поднимается вместе с winws.exe (``ProcessManager.start``),
        поэтому после перезапуска движков его mixed-inbound
        ``127.0.0.1:{mixed_port}`` уже слушается. Проверка через этот
        прокси идёт тем же маршрутом, что и браузер:
        ``httpx -> sing-box DoH 1.1.1.1 -> direct -> winws.exe``.
        Если порт закрыт (sing-box не запущен) — ``None``: прямая проверка.
        """
        port = self._manager.settings.mixed_port
        if port and port_in_use("127.0.0.1", port):
            return f"http://127.0.0.1:{port}"
        return None

    def _cancelled(self, profile_id: str) -> CalibrationResult:
        log.info("Калибровка %s отменена", profile_id)
        return CalibrationResult(profile_id, False, "", STEP_CANCELLED, cancelled=True)

    # ------------------------------------------------------------------
    # Шаг 1 — базовая стратегия zapret с hostlist профиля
    # ------------------------------------------------------------------
    def _step1_hostlist(self, profile: Profile, report: StageReporter) -> CalibrationResult:
        if self.cancel.is_set():
            return self._cancelled(profile.id)

        report(profile.id, STEP_HOSTLIST)
        self._store.update(
            profile.id, active_engine=ENGINE_ZAPRET, strategy_args=list(DEFAULT_STRATEGY)
        )
        if not self._apply_and_check(profile.id, timeout=STEP_TIMEOUT):
            return CalibrationResult(
                profile.id, False, ENGINE_ZAPRET, "Базовая стратегия zapret не сработала"
            )

        report(profile.id, "Шаг 1 успешен")
        return CalibrationResult(
            profile.id, True, ENGINE_ZAPRET, "Сработала базовая стратегия zapret"
        )

    # ------------------------------------------------------------------
    # Шаг 2 — перебор пресетов zapret, затем ByeDPI
    # ------------------------------------------------------------------
    def _step2_dpi(self, profile: Profile, report: StageReporter) -> CalibrationResult:
        if self.cancel.is_set():
            return self._cancelled(profile.id)

        report(profile.id, STEP_DPI)

        for name, args in ZAPRET_PRESETS:
            if self.cancel.is_set():
                return self._cancelled(profile.id)
            self._store.update(profile.id, active_engine=ENGINE_ZAPRET, strategy_args=list(args))
            if self._apply_and_check(profile.id, timeout=STEP_TIMEOUT):
                report(profile.id, f"Шаг 2 успешен: zapret/{name}")
                return CalibrationResult(
                    profile.id, True, ENGINE_ZAPRET, f"Подобран пресет zapret: {name}"
                )

        for name, args in BYEDPI_PRESETS:
            if self.cancel.is_set():
                return self._cancelled(profile.id)
            self._store.update(profile.id, active_engine=ENGINE_BYEDPI, strategy_args=list(args))
            if self._apply_and_check(profile.id, timeout=STEP_TIMEOUT, via_proxy=True):
                report(profile.id, f"Шаг 2 успешен: ByeDPI/{name}")
                return CalibrationResult(
                    profile.id, True, ENGINE_BYEDPI, f"Подобран пресет ByeDPI: {name}"
                )

        return CalibrationResult(profile.id, False, ENGINE_BYEDPI, "Пресеты DPI не помогли")

    # ------------------------------------------------------------------
    # Telegram: только туннель (Шаг 3) — Шаги 1–2 пропускаются
    # ------------------------------------------------------------------
    def _step3_tunnel_only(self, profile: Profile, report: StageReporter) -> CalibrationResult:
        """Прямой переход к Шагу 3 для Telegram-профилей.

        Шаги 1 (Zapret) и 2 (ByeDPI) для Telegram бесполезны — DPI режет
        MTProto на уровне дата-центров, поэтому сразу подбирается туннель:

        1. пользовательский ``fallback_url`` (профиль или «Настройки»);
        2. сохранённые ``verified_nodes.json``;
        3. автопул публичных серверов (:meth:`_step3_auto_pool`).
        """
        if self.cancel.is_set():
            return self._cancelled(profile.id)

        report(profile.id, "Telegram: DPI-методы пропущены, подбираю туннель (Шаг 3)…")

        # 1. Пользовательский сервер — проверяем первым (профиль или настройки).
        settings = self._manager.settings
        user_url = (profile.fallback_url or "").strip() or (
            getattr(settings, "fallback_url", "") or ""
        ).strip()
        if user_url:
            # Telegram обходится строго через sing-box: принудительно ставим
            # движок туннеля, выключаем гибрид и чистим DPI-стратегию, а
            # найденный URL записываем в профиль — build_config построит
            # outbound из profile.fallback_url. Перезапуск движков выполняет
            # _apply_and_check уже под новым состоянием профиля.
            self._store.update(
                profile.id,
                active_engine=ENGINE_SINGBOX,
                hybrid_mode=False,
                strategy_args=[],
                fallback_url=user_url,
            )
            if self._apply_and_check(profile.id, timeout=STEP_TIMEOUT, via_proxy=True):
                report(profile.id, "Шаг 3 успешен: туннель sing-box")
                return CalibrationResult(
                    profile.id,
                    True,
                    ENGINE_SINGBOX,
                    "Telegram: профиль переведён на sing-box (DoH/резервный outbound)",
                )
            if self.cancel.is_set():
                return self._cancelled(profile.id)
            # Пользовательский сервер не помог — падаем в автопул.
            report(profile.id, "Telegram: пользовательский сервер не ответил — пробую автопул…")

        # 2–3. verified_nodes.json, затем автопул публичных узлов.
        return self._step3_auto_pool(profile, report)

    # ------------------------------------------------------------------
    # Шаг 3 — туннель через sing-box
    # ------------------------------------------------------------------
    def _step3_tunnel(self, profile: Profile, report: StageReporter) -> CalibrationResult:
        if self.cancel.is_set():
            return self._cancelled(profile.id)

        report(profile.id, STEP_TUNNEL)
        settings = self._manager.settings

        # 1. Пользовательский сервер из «Настроек» — проверяем первым.
        if settings.has_fallback:
            self._store.update(profile.id, active_engine=ENGINE_SINGBOX)
            if self._apply_and_check(profile.id, timeout=STEP_TIMEOUT, via_proxy=True):
                report(profile.id, "Шаг 3 успешен: туннель sing-box")
                return CalibrationResult(
                    profile.id,
                    True,
                    ENGINE_SINGBOX,
                    "Профиль переведён на sing-box (DoH/резервный outbound)",
                )
            message = "Туннель sing-box не помог — проверьте резервный сервер и DoH в настройках"
            report(profile.id, message)
            return CalibrationResult(profile.id, False, ENGINE_SINGBOX, message)

        # 2. Автопул: публичные серверы с GitHub (settings.fallback_url пуст).
        return self._step3_auto_pool(profile, report)

    def _save_tunnel_node(self, profile: Profile, node_url: str) -> None:
        """Сохраняет найденный узел Шага 3 в профиль и фиксирует движок.

        Для Telegram-профилей дополнительно принудительно выставляет
        ``hybrid_mode=False`` и пустую стратегию: Telegram обходится строго
        туннелем, и остаточное гибридное/DPI-состояние увело бы трафик мимо
        sing-box. Общий ``settings.fallback_url`` не трогаем — рабочий узел
        живёт в профиле.
        """
        updates: dict = {
            "active_engine": ENGINE_SINGBOX,
            "fallback_url": node_url,
        }
        if is_telegram_profile(profile):
            updates["hybrid_mode"] = False
            updates["strategy_args"] = []
        self._store.update(profile.id, **updates)

    def _step3_auto_pool(self, profile: Profile, report: StageReporter) -> CalibrationResult:
        """Шаг 3 без пользовательского сервера: автопул бесплатных узлов.

        Сначала прогоняет сохранённые ``verified_nodes.json`` через
        ``_probe_nodes_parallel``: умершие удаляются из обоих файлов, а если
        есть живой — сразу подключается самый быстрый.

        Если живых в ``verified_nodes.json`` нет — прогоняет **пачки по 25
        штук** ``free_nodes.json`` (обновляя статус на карточке),
        нерабочие удаляются через ``prune_dead_nodes()``. Как только в
        пачке найден хотя бы один рабочий узел (прошедший проверку
        ``api.telegram.org`` / ``t.me`` И ``check_telegram_dc`` по
        SOCKS5+TLS) — все рабочие узлы пачки сохраняются в
        ``configs/verified_nodes.json``, а подбор завершается немедленно:
        подключается самый быстрый из найденных.
        """
        if self.cancel.is_set():
            return self._cancelled(profile.id)

        report(profile.id, "Шаг 3: скачиваю и проверяю списки серверов с GitHub…")
        cache_path = self._free_nodes_cache_path()
        verified_path = self._verified_nodes_path()
        nodes = fetch_and_cache_nodes(cache_path, progress_cb=lambda text: report(profile.id, text))
        if self.cancel.is_set():
            return self._cancelled(profile.id)

        if not nodes:
            message = (
                "Шаг 3 невозможен: ни один источник публичных серверов не отдал "
                "рабочие узлы. Проверьте интернет-соединение или укажите свой "
                "VLESS/Shadowsocks/SOCKS5 URL в «Настройках»."
            )
            report(profile.id, message)
            return CalibrationResult(profile.id, False, ENGINE_SINGBOX, message)

        # 1. Сначала прогоняем сохранённые verified_nodes.json.
        verified_nodes = load_verified_nodes(verified_path)
        if verified_nodes:
            report(profile.id, f"Шаг 3: проверяю {len(verified_nodes)} сохранённых узлов…")
            alive = self._probe_nodes_parallel(profile, verified_nodes)
            if self.cancel.is_set():
                return self._cancelled(profile.id)

            if alive is not None:
                # Есть живой — сразу подключаем самый быстрый.
                report(profile.id, f"Шаг 3: найден живой узел из verified_nodes")
                self._save_tunnel_node(profile, alive)
                try:
                    self._manager.start(self._store.all())
                except EngineError as exc:
                    self._store.update(profile.id, fallback_url="")
                    message = f"Шаг 3: движок не запущен — {exc}"
                    report(profile.id, message)
                    return CalibrationResult(profile.id, False, ENGINE_SINGBOX, message)

                report(profile.id, "Шаг 3 успешен: авто-туннель sing-box")
                return CalibrationResult(
                    profile.id,
                    True,
                    ENGINE_SINGBOX,
                    "Шаг 3 успешен: авто-туннель sing-box (публичный сервер)",
                )

            # Все умершие — удаляем из обоих файлов.
            prune_dead_nodes(cache_path, verified_nodes)
            save_verified_nodes(verified_path, [])

        # 2. Прогоняем пачки по FREE_NODE_BATCH_SIZE (25) узлов. Как только
        #    в текущей пачке найден хотя бы один рабочий узел — сохраняем
        #    все рабочие узлы пачки в verified_nodes.json, удаляем не
        #    сработавшие из free_nodes.json и сразу подключаем самый
        #    быстрый из найденных (не дожидаясь проверки остальных сотен).
        total = len(nodes)
        checked = 0
        for start in range(0, total, FREE_NODE_BATCH_SIZE):
            if self.cancel.is_set():
                return self._cancelled(profile.id)
            batch = nodes[start : start + FREE_NODE_BATCH_SIZE]
            report(profile.id, f"Шаг 3: проверено {checked}/{total} (рабочих: 0)…")
            working_nodes = self._probe_nodes_parallel_all(profile, batch)
            checked += len(batch)
            if working_nodes:
                # Не сработавшие узлы пачки — удаляем из free_nodes.json.
                dead = [node for node in batch if node not in working_nodes]
                if dead:
                    prune_dead_nodes(cache_path, dead)
                # Сохраняем все рабочие узлы пачки и подключаем самый
                # быстрый из найденных (первый в порядке завершения
                # проверок — самый быстрый отклик).
                save_verified_nodes(verified_path, working_nodes)
                fastest = working_nodes[0]
                report(profile.id, f"Шаг 3: найден рабочий узел — подключаю {fastest}")
                self._save_tunnel_node(profile, fastest)
                try:
                    self._manager.start(self._store.all())
                except EngineError as exc:
                    self._store.update(profile.id, fallback_url="")
                    message = f"Шаг 3: движок не запущен — {exc}"
                    report(profile.id, message)
                    return CalibrationResult(profile.id, False, ENGINE_SINGBOX, message)

                report(profile.id, "Шаг 3 успешен: авто-туннель sing-box")
                return CalibrationResult(
                    profile.id,
                    True,
                    ENGINE_SINGBOX,
                    "Шаг 3 успешен: авто-туннель sing-box (публичный сервер)",
                )

        # Все пачки проверены, живых нет.
        prune_dead_nodes(cache_path, nodes)
        message = (
            "Шаг 3 невозможен: ни один из быстрых публичных серверов не помог. "
            "Укажите свой VLESS/Shadowsocks/SOCKS5 URL в «Настройках»."
        )
        report(profile.id, message)
        return CalibrationResult(profile.id, False, ENGINE_SINGBOX, message)

    # ------------------------------------------------------------------
    # Шаг 3 — параллельный батч-тест автопула
    # ------------------------------------------------------------------
    def _probe_nodes_parallel(
        self,
        profile: Profile,
        candidates: list[str],
        batch_size: int = FREE_NODE_BATCH_SIZE,
    ) -> str | None:
        """Параллельный батч-тест узлов Шага 3: первый живой URL или ``None``.

        Вместо медленного последовательного перезапуска всех движков и
        WinDivert на каждый из 30 узлов пачка из ``batch_size`` кандидатов
        проверяется одновременно: для каждого поднимается лёгкий временный
        ``sing-box`` (:meth:`_probe_node`) на отдельном свободном порту,
        контрольный URL проверяется параллельно, временные процессы
        завершаются сразу. Как только в пачке найден первый живой узел —
        он возвращается немедленно (ожидание остальных воркеров не
        блокирует; они сами завершают свои временные sing-box).
        """
        probe_urls = (
            list(TELEGRAM_PROBE_URLS)
            if is_telegram_profile(profile)
            else ["https://www.google.com/generate_204"]
        )
        used_ports: set[int] = set()
        for start in range(0, len(candidates), batch_size):
            if self.cancel.is_set():
                return None
            batch = candidates[start:start + batch_size]
            # Порты пачки резервируются заранее и последовательно, чтобы
            # параллельные воркеры не заняли один и тот же порт.
            tasks: list[tuple[str, int]] = []
            for node in batch:
                port = allocate_port("127.0.0.1", PROBE_PORT_START, PROBE_PORT_END, used_ports)
                if port is None:
                    log.warning("Шаг 3: нет свободных портов для батч-теста — узел пропущен")
                    continue
                used_ports.add(port)
                tasks.append((node, port))
            if not tasks:
                continue

            # Событие «узел найден»: воркеры, ещё не начавшие HTTP-проверку,
            # сворачиваются сразу, не поднимая ради неё временный sing-box.
            found = threading.Event()
            executor = ThreadPoolExecutor(max_workers=len(tasks))
            try:
                futures = {
                    executor.submit(self._probe_node, node, port, probe_urls, found): node
                    for node, port in tasks
                }
                for future in as_completed(futures):
                    node = futures[future]
                    try:
                        alive = future.result()
                    except Exception as exc:  # noqa: BLE001 - один сбой не роняет батч
                        log.debug("Батч-тест узла %s завершился ошибкой: %s", node, exc)
                        alive = False
                    if alive:
                        # Первый живой узел пачки — возвращаем немедленно.
                        found.set()
                        return node
            finally:
                # Отменённые воркеры не стартуют; уже запущенные завершат
                # проверку и сами остановят свои временные sing-box.
                executor.shutdown(wait=False, cancel_futures=True)
        return None

    def _probe_nodes_parallel_all(
        self,
        profile: Profile,
        candidates: list[str],
        batch_size: int = FREE_NODE_BATCH_SIZE,
    ) -> list[str]:
        """Батч-тест пачки узлов: **все** рабочие URL пачки в порядке отклика.

        В отличие от :meth:`_probe_nodes_parallel` (возвращает первый
        живой и сворачивает воркеров) этот метод дожидается завершения
        всех воркеров пачки и возвращает список всех прошедших проверку
        узлов (``api.telegram.org`` / ``t.me`` И ``check_telegram_dc``
        для Telegram-профилей). Порядок — завершение проверок, т.е.
        самый быстрый узел первым. Пустой список — пачка целиком мёртвая.
        """
        probe_urls = (
            list(TELEGRAM_PROBE_URLS)
            if is_telegram_profile(profile)
            else ["https://www.google.com/generate_204"]
        )
        working: list[str] = []
        used_ports: set[int] = set()
        for start in range(0, len(candidates), batch_size):
            if self.cancel.is_set():
                break
            batch = candidates[start : start + batch_size]
            tasks: list[tuple[str, int]] = []
            for node in batch:
                port = allocate_port("127.0.0.1", PROBE_PORT_START, PROBE_PORT_END, used_ports)
                if port is None:
                    log.warning("Шаг 3: нет свободных портов для батч-теста — узел пропущен")
                    continue
                used_ports.add(port)
                tasks.append((node, port))
            if not tasks:
                continue

            executor = ThreadPoolExecutor(max_workers=len(tasks))
            try:
                futures = {
                    executor.submit(self._probe_node, node, port, probe_urls, None): node
                    for node, port in tasks
                }
                for future in as_completed(futures):
                    node = futures[future]
                    try:
                        alive = future.result()
                    except Exception as exc:  # noqa: BLE001 - один сбой не роняет батч
                        log.debug("Батч-тест узла %s завершился ошибкой: %s", node, exc)
                        alive = False
                    if alive:
                        working.append(node)
            finally:
                executor.shutdown(wait=False, cancel_futures=True)
            if working:
                # Есть рабочие узлы пачки — остальные пачки не проверяем.
                break
        return working

    def _build_probe_config(self, node_url: str, port: int) -> dict:
        """Создаёт временный конфиг sing-box для батч-теста одного узла.

        Схема sing-box 1.12+/1.14 (проверено ``sing-box check``):

        * в ``dns.rules`` поле ``outbound`` **удалено** в 1.12+ — правила
          DNS не задаём вовсе; адрес прокси-сервера резолвится напрямую
          через ``domain_resolver: "dns_direct"`` у outbound'ов, а запросы
          целевого сайта (``api.telegram.org``) идут через ``dns_proxy``
          (1.1.1.1) внутри туннеля;
        * ``domain_resolver`` обязателен у **каждого** dialer-outbound
          (и ``direct``, и ``proxy``) — без него 1.14 отказывается
          запускаться (миграция 1.12 «outbound DNS rule items →
          domain_resolver»);
        * legacy-поле ``sniff`` у inbound удалено в 1.13 — сниффинг
          вынесен в route-rule ``{"action": "sniff"}``.
        """
        outbound = parse_fallback_url(node_url)
        if outbound is None:
            raise ValueError(f"Неподдерживаемый URL узла: {node_url}")

        outbound = {**outbound, "tag": "proxy", "domain_resolver": "dns_direct"}
        return {
            "log": {"level": "warn", "timestamp": False},
            "dns": {
                "servers": [
                    {
                        "tag": "dns_direct",
                        "type": "udp",
                        "server": "77.88.8.8",
                    },
                    {
                        "tag": "dns_proxy",
                        "type": "udp",
                        "server": "1.1.1.1",
                        "detour": "proxy",
                    },
                ],
                "final": "dns_proxy",
            },
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "probe-in",
                    "listen": "127.0.0.1",
                    "listen_port": port,
                },
            ],
            "outbounds": [
                {"type": "direct", "tag": "direct", "domain_resolver": "dns_direct"},
                outbound,
            ],
            "route": {
                "rules": [
                    {"protocol": "dns", "action": "hijack-dns"},
                    {"action": "sniff", "inbound": "probe-in"},
                    {"inbound": "probe-in", "outbound": "proxy"},
                ],
                "final": "proxy",
                "auto_detect_interface": True,
            },
        }

    def _probe_node(
        self,
        node_url: str,
        port: int,
        probe_urls: list[str] | str,
        found_event: threading.Event | None = None,
    ) -> bool:
        """Один узел через лёгкий временный sing-box: ``True`` — живой.

        Проверка идёт по **набору** контрольных URL: для Telegram-профилей
        узел считается живым, если ответил хотя бы один из ключевых URL —
        ``api.telegram.org`` **или** ``t.me`` (``web.telegram.org`` в
        решении не участвует: он медленный и не должен отбрасывать рабочий
        узел). Для прочих профилей достаточно ответа единственного URL.
        """
        if isinstance(probe_urls, str):
            probe_urls = [probe_urls]
        if self.cancel.is_set():
            return False
        outbound = parse_fallback_url(node_url)
        if outbound is None:
            log.debug("Батч-тест: URL узла не распознан: %s", node_url)
            return False
        config = self._build_probe_config(node_url, port)
        
        singbox_path = getattr(self._manager, "singbox_path", None)
        if singbox_path is None or not Path(singbox_path).is_file():
            log.warning("Батч-тест Шага 3: sing-box.exe не найден — проверка пропущена")
            return False

        proc: subprocess.Popen | None = None
        tmp_dir: Path | None = None
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="netorch-probe-"))
            config_path = tmp_dir / "sing-box.json"
            config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
            proc = subprocess.Popen(
                [str(singbox_path), "run", "-c", str(config_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            # Ждём, пока временный inbound начнёт слушать (sing-box
            # стартует за ~0.3-0.5 с); процесс, упавший на старте,
            # не ждём до таймаута.
            deadline = time.monotonic() + PROBE_START_TIMEOUT
            while time.monotonic() < deadline:
                if self.cancel.is_set():
                    return False
                if found_event is not None and found_event.is_set():
                    return False
                if proc.poll() is not None:
                    log.debug(
                        "Батч-тест: временный sing-box завершился на старте (код %s)",
                        proc.returncode,
                    )
                    return False
                if _port_listening(port):
                    break  # inbound слушает — порт занят самим sing-box
                time.sleep(0.1)
            else:
                log.debug(
                    "Батч-тест: временный sing-box не поднялся за %.1f с",
                    PROBE_START_TIMEOUT,
                )
                return False

            return self._check_probe_urls(
                probe_urls, f"socks5h://127.0.0.1:{port}"
            )
        except OSError as exc:
            log.debug("Батч-тест узла %s: ошибка запуска: %s", node_url, exc)
            return False
        finally:
            if proc is not None:
                _terminate(proc)
            if tmp_dir is not None:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def _check_probe_urls(self, probe_urls: list[str], proxy_url: str) -> bool:
        """Проверка набора контрольных URL через один прокси.

        Для Telegram-профиля (несколько URL) узел считается живым, если
        ответил **хотя бы один** из ключевых URL: ``api.telegram.org``
        **или** ``t.me``, **и** дата-центр Telegram ``149.154.167.50:443``
        отвечает через тот же туннель (:func:`check_telegram_dc`).
        ``web.telegram.org`` намеренно не участвует в решении — он часто
        отвечает медленно и не должен отбрасывать заведомо рабочий узел.
        Для одиночного URL достаточно его ответа; для прочих наборов
        (не Telegram) должны ответить все.
        """
        if len(probe_urls) == 1:
            return quick_check(
                probe_urls[0],
                proxy_url=proxy_url,
                timeout=FALLBACK_CHECK_TIMEOUT,
                min_bytes=0,
            )
        # Telegram: достаточно ответа хотя бы одного ключевого URL
        # (api.telegram.org ИЛИ t.me) — см. докстринг. Дополнительно
        # обязательна проверка дата-центра 149.154.167.50:443 через тот же
        # туннель: узел годится, только если ответил ключевой URL И жив DC.
        core = [u for u in probe_urls if u in (TELEGRAM_REQUIRED_URL, "https://t.me")]
        if core:
            with ThreadPoolExecutor(max_workers=len(core) + 1) as executor:
                futures = [
                    executor.submit(
                        quick_check, url, proxy_url=proxy_url,
                        timeout=FALLBACK_CHECK_TIMEOUT, min_bytes=0,
                    )
                    for url in core
                ]
                dc_future = executor.submit(check_telegram_dc, proxy_url)
                urls_ok = any(f.result() for f in futures)
                return urls_ok and dc_future.result()
        # Общий случай: все URL должны ответить.
        with ThreadPoolExecutor(max_workers=len(probe_urls)) as executor:
            futures = [
                executor.submit(
                    quick_check, url, proxy_url=proxy_url,
                    timeout=FALLBACK_CHECK_TIMEOUT, min_bytes=0,
                )
                for url in probe_urls
            ]
            return all(f.result() for f in futures)

    def _free_nodes_cache_path(self) -> Path:
        """Путь кэша configs/free_nodes.json (frozen-совместимо)."""
        if self._configs_dir is not None:
            return self._configs_dir / "free_nodes.json"
        # Фолбэк: каталог конфига sing-box менеджера (у ProcessManager есть
        # singbox_config_path; в тестах его может не быть).
        config_path = getattr(self._manager, "singbox_config_path", None)
        if config_path is not None:
            return Path(config_path).parent / "free_nodes.json"
        return Path("configs") / "free_nodes.json"

    def _verified_nodes_path(self) -> Path:
        """Путь к кэшу configs/verified_nodes.json (frozen-совместимо)."""
        if self._configs_dir is not None:
            return self._configs_dir / "verified_nodes.json"
        config_path = getattr(self._manager, "singbox_config_path", None)
        if config_path is not None:
            return Path(config_path).parent / "verified_nodes.json"
        return Path("configs") / "verified_nodes.json"

    def _try_fallback_url(self, profile_id: str, node_url: str) -> bool:
        """Проверяет один бесплатный узел: сохраняет его в профиль,
        перезапускает движки и проверяет цель через mixed-порт sing-box.

        Использует быстрый HTTP-запрос с таймаутом 2.5 сек и ``min_bytes=0``:
        для Telegram-профилей — ``https://api.telegram.org`` (любой ответ
        < 500), для остальных — ``https://www.google.com/generate_204``.
        """
        if self.cancel.is_set():
            return False
        self._store.update(profile_id, fallback_url=node_url, active_engine=ENGINE_SINGBOX)
        if not self._apply_and_check(profile_id, timeout=FALLBACK_CHECK_TIMEOUT, via_proxy=True):
            # Узел не сработал — сбрасываем, чтобы build_config не строил
            # конфиг с заведомо мёртвым резервным outbound.
            self._store.update(profile_id, fallback_url="")
            return False
        # Успех: сервер остаётся сохранённым в профиле, движки уже подняты.
        return True

    # ------------------------------------------------------------------
    # Вспомогательное
    # ------------------------------------------------------------------
    def _wait_driver_init(self, engine: str) -> None:
        """Пауза инициализации перехвата после ``manager.start()``.

        winws.exe + WinDivert64.sys поднимаются не мгновенно: проверка
        сразу после start() ловит ещё не работающий перехват и даёт
        ложный провал. ciadpi.exe стартует быстрее — пауза короче.
        """
        if engine == ENGINE_ZAPRET:
            time.sleep(ZAPRET_INIT_DELAY)
        elif engine == ENGINE_BYEDPI:
            time.sleep(BYEDPI_INIT_DELAY)

    def _apply_and_check(self, profile_id: str, timeout: float, via_proxy: bool = False) -> bool:
        """Перезапускает движки под новым состоянием профиля и проверяет цель."""
        if self.cancel.is_set():
            return False

        try:
            self._manager.start(self._store.all())
        except EngineError as exc:
            profile = self._store.get(profile_id)
            log.warning("Калибровка %s: движок не запущен — %s", profile.name if profile else profile_id, exc)
            return False

        if self.cancel.is_set():
            return False

        # Профиль перечитываем после старта: менеджер мог выдать локальный порт.
        profile = self._store.get(profile_id)
        if profile is None:
            return False

        # Даём драйверу времени подняться до первой проверки.
        self._wait_driver_init(profile.active_engine)

        url = profile.check_url
        if via_proxy and profile.active_engine == ENGINE_BYEDPI and profile.local_port:
            return check_via_proxy(url, "127.0.0.1", profile.local_port, timeout=timeout)
        if via_proxy:
            mixed_port = self._manager.settings.mixed_port
            if timeout == FALLBACK_CHECK_TIMEOUT:
                # Автопул (Шаг 3): быстрый probe с min_bytes=0.
                return self._probe_via_mixed_proxy(profile, mixed_port, timeout)
            # Шаг 3 с пользовательским сервером: цель проверяется через
            # mixed-порт sing-box (тот же маршрут, что и браузер:
            # httpx -> sing-box DoH -> direct -> winws.exe). При неудаче —
            # быстрый probe с min_bytes=0 (204/короткие ответы не
            # отбрасываются как «шейпинг»).
            if check_via_proxy(url, "127.0.0.1", mixed_port, timeout=timeout):
                return True
            return self._probe_via_mixed_proxy(profile, mixed_port, timeout)
        # FIX (живой тест RuTracker): при zapret-стратегиях проверка раньше
        # шла напрямую (proxy_url=None) через отравленный DNS провайдера и
        # Site не проходил Шаг 1, хотя браузер через тот же winws.exe работал.
        # Если mixed-порт sing-box уже открыт — проверяем через него:
        # httpx -> sing-box DoH 1.1.1.1 -> direct -> winws.exe.
        return quick_check(url, proxy_url=self._mixed_proxy_url(), timeout=timeout)

    def _probe_via_mixed_proxy(self, profile: Profile, mixed_port: int, timeout: float) -> bool:
        """Быстрая проверка через socks5h mixed-порт sing-box с ``min_bytes=0``.

        quick_check с дефолтным ``min_bytes=16384`` отбрасывает пустые ответы
        (204 No Content / короткие API-ответы) как «шейпинг». Telegram-профилю
        нужен узел, через который реально проходят дата-центры Telegram:
        проверяем ``api.telegram.org``, принимая любой HTTP-ответ < 500
        (200/302/404 — всё валидно). Для остальных профилей —
        ``generate_204`` (204, 0 байт).
        """
        probe_urls = (
            list(TELEGRAM_PROBE_URLS)
            if is_telegram_profile(profile)
            else ["https://www.google.com/generate_204"]
        )
        return self._check_probe_urls(probe_urls, f"socks5h://127.0.0.1:{mixed_port}")