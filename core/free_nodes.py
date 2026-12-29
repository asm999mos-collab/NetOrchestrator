"""Автопул публичных серверов (VLESS/Shadowsocks/SOCKS5) с GitHub для Шага 3.

Когда пользователь не указал свой сервер в «Настройках» (``settings.fallback_url``
пуст), Шаг 3 калибратора берёт публичные подписки с GitHub, фильтрует ссылки
парсером :func:`core.settings.parse_fallback_url`, кэширует результат в
``configs/free_nodes.json`` и отбирает самые быстрые живые узлы по TCP-RTT.

* :func:`fetch_and_cache_nodes` — загрузка + кэш (``max_age_sec`` по умолчанию 6 ч);
* :func:`pick_fastest_nodes` — параллельный TCP-пинг и сортировка по задержке.

Ошибки сети не пробрасываются наружу: недоступный источник пропускается
с warning, а при полном отсутствии узлов вызывающий код (калибратор)
возвращает понятное сообщение.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from typing import Callable

import httpx

from .settings import parse_fallback_url

log = logging.getLogger("netorchestrator.free_nodes")

#: Проверенные публичные GitHub raw-источники со списками vless://, ss://,
#: socks5:// узлов (plain-text построчно либо base64-подписки). Свежие
#: SOCKS5-списки (TheSpeedX/monosans/hookzof) отдают голые ``ip:port``
#: строки — они преобразуются в ``socks5://ip:port`` при парсинге.
FREE_NODE_SOURCES: tuple[str, ...] = (
    # Приоритетный пул igareck/vpn-configs-for-russia: проверенные узлы
    # с рабочими из РФ нодами (BLACK VLESS + белые CIDR/SNI-списки РФ).
    # Прямые ссылки через /main/ (без /refs/heads/) — стабильнее и короче.
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS_WEAK_DPI_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub3.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub4.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/all_extracted_configs.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/mix",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    # Свежие SOCKS5-списки (ip:port построчно) — для Telegram стабильнее
    # перегруженных VLESS-узлов.
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
)

#: Максимальный размер пула, сохраняемого в кэш. None = безлимитно.
MAX_POOL_SIZE: int | None = None

#: Квота узлов на каждый источник. None = безлимитно.
PER_SOURCE_QUOTA: int | None = None

#: Квота узлов на каждый источник igareck (приоритетный пул). None = безлимитно.
IGARECK_PER_SOURCE_QUOTA: int | None = None

#: Квота узлов на каждый источник (не-igareck). None = безлимитно.
OTHER_PER_SOURCE_QUOTA: int | None = None

#: Максимальное число сырых кандидатов до TCP-фильтра (суммарно).
#: Без ограничения мировые списки давали 11 230 кандидатов, из-за чего
#: многопоточный отбор висел минуты без обновления счётчика.
MAX_RAW_CANDIDATES = 600

#: Минимум кандидатов из приоритетных источников igareck, при недоборе
#: которого добираемся общими источниками (до MAX_RAW_CANDIDATES).
IGARECK_MIN_CANDIDATES = 250

#: Максимум живых узлов, сохраняемых в кэш configs/free_nodes.json.
MAX_CACHE_NODES = 250

#: Таймаут одной загрузки источника, секунд.
FETCH_TIMEOUT = 6.0

#: Таймаут TCP-проверки одного узла, секунд.
TCP_FILTER_TIMEOUT = 0.8

#: Количество воркеров для TCP-фильтра.
TCP_FILTER_WORKERS = 100

#: Период обновления прогресс-счётчика TCP-фильтра (проверенных узлов).
PROGRESS_EVERY = 50

#: Схемы, которые считаем валидной ссылкой узла.
_NODE_SCHEMES = ("vless://", "ss://", "socks5://", "socks://", "socks5h://", "vmess://")

#: Признаки серверов внутри РФ или Ирана: с таких узлов доступ к Telegram
#: всё равно заблокирован (ТСПУ режет российские дата-центры, а Иран
#: блокирует Telegram национально), поэтому они исключаются из автопула.
_CENSORED_REGION_MARKERS: tuple[str, ...] = (
    "🇷🇺", "🇮🇷",
    "russia", "moscow", "iran", "tehran", "irancell", "hamrah",
)

#: Доменные зоны серверов внутри РФ / Ирана.
_CENSORED_REGION_TLDS: tuple[str, ...] = (".ru", ".ir")

#: Голые строки ``ip:port`` из SOCKS5-списков GitHub (TheSpeedX, monosans,
#: hookzof): четыре десятичных октета и порт 1-65535.
_IP_PORT_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$")

#: Схемы SOCKS-ссылок (для балансировки выборки в :func:`pick_fastest_nodes`).
_SOCKS_SCHEMES: tuple[str, ...] = ("socks5://", "socks://", "socks5h://")


def normalize_ip_port_line(line: str) -> str | None:
    """Голая строка ``ip:port`` → ``socks5://ip:port``, иначе ``None``.

    Списки SOCKS5-прокси на GitHub отдают построчно ``ip:port`` без схемы;
    преобразуем их в валидную ссылку ``socks5://``. Проверяются октеты
    (0-255) и диапазон порта (1-65535); пустые строки, комментарии и
    мусор отбрасываются.
    """
    match = _IP_PORT_RE.match((line or "").strip())
    if match is None:
        return None
    octets = [int(group) for group in match.groups()[:4]]
    port = int(match.group(5))
    if any(octet > 255 for octet in octets) or not (1 <= port <= 65535):
        return None
    return f"socks5://{match.group(1)}.{match.group(2)}.{match.group(3)}.{match.group(4)}:{port}"


def is_socks_link(link: str) -> bool:
    """``True`` — ссылка SOCKS5/socks/socks5h (для балансировки автопула)."""
    return (link or "").lower().startswith(_SOCKS_SCHEMES)


def is_censored_region_node(url: str) -> bool:
    """``True`` — ссылка указывает на сервер внутри РФ или Ирана.

    Проверяются хост ссылки и фрагмент после ``#`` (там часто лежит
    домен/подпись узла): флаги ``🇷🇺``/``🇮🇷``, слова ``russia``,
    ``moscow``, ``iran``, ``tehran``, ``irancell``, ``hamrah`` и домены
    в зонах ``.ru`` / ``.ir``.

    Для ``vmess://`` ссылок дополнительно проверяется поле ``ps`` внутри
    base64-JSON (там может быть подпись узла с флагом или доменом).
    """
    lowered = (url or "").lower()
    if any(marker in lowered for marker in _CENSORED_REGION_MARKERS):
        return True
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        host = ""
    fragment = lowered.split("#", 1)[1] if "#" in lowered else ""
    fragment_host = fragment.split("/")[0].split(":")[0].strip()
    for candidate in (host, fragment_host):
        if candidate and any(candidate.endswith(tld) for tld in _CENSORED_REGION_TLDS):
            return True

    # Для vmess:// проверяем поле ps внутри base64-JSON.
    if lowered.startswith("vmess://"):
        import base64
        import json

        b64_part = url[len("vmess://"):].strip()
        if b64_part:
            padding = "=" * (-len(b64_part) % 4)
            try:
                decoded = base64.b64decode(b64_part + padding).decode("utf-8")
                data = json.loads(decoded)
                ps = (data.get("ps") or "").lower()
                if any(marker in ps for marker in _CENSORED_REGION_MARKERS):
                    return True
                # Проверяем .ru/.ir в ps.
                for candidate in (ps, ps.split("/")[0].split(":")[0].strip()):
                    if candidate and any(candidate.endswith(tld) for tld in _CENSORED_REGION_TLDS):
                        return True
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
                pass  # Невалидный base64 — игнорируем.

    return False


# ----------------------------------------------------------------------
# Разбор текста подписки
# ----------------------------------------------------------------------
def _decode_base64_subscription(text: str) -> str:
    """Пробует base64-декодировать всю подписку (с выравниванием длины)."""
    compact = "".join(text.split())
    if not compact:
        return ""
    padding = "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(compact + padding).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""


def extract_node_links(text: str) -> list[str]:
    """Достаёт ссылки узлов из текста подписки (plain-text, ``ip:port`` или base64).

    Если в тексте нет ``://`` — сначала пробуем plain-список голых
    ``ip:port`` строк (SOCKS5-подписки TheSpeedX/monosans/hookzof):
    каждая валидная строка преобразуется в ``socks5://ip:port``. Если
    ip:port-строк нет — считаем текст base64-подпиской и декодируем.
    Оставляет только строки со схемами vless/ss/socks5, отбрасывая мусор,
    комментарии и дубликаты (порядок сохраняется).
    """
    if "://" not in text:
        converted = [normalize_ip_port_line(raw) for raw in text.splitlines()]
        if any(item is not None for item in converted):
            text = "\n".join(item for item in converted if item is not None)
        else:
            decoded = _decode_base64_subscription(text)
            if decoded and "://" in decoded:
                text = decoded

    links: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lowered = line.lower()
        if not lowered.startswith(_NODE_SCHEMES):
            continue
        if line in seen:
            continue
        seen.add(line)
        links.append(line)
    return links


def filter_valid_nodes(links: list[str], limit: int | None = MAX_POOL_SIZE) -> list[str]:
    """Оставляет только ссылки, которые ``parse_fallback_url`` парсит без ошибки.

    ``limit=None`` — безлимитно (все валидные ссылки).
    """
    result: list[str] = []
    seen: set[str] = set()
    for link in links:
        if link in seen:
            continue
        try:
            outbound = parse_fallback_url(link)
        except Exception:  # noqa: BLE001 - битая ссылка не должна ронять пул
            outbound = None
        if outbound is None:
            continue
        seen.add(link)
        result.append(link)
        if limit is not None and len(result) >= limit:
            break
    return result


# ----------------------------------------------------------------------
# Загрузка и кэш
# ----------------------------------------------------------------------
def _read_cache(cache_path: Path) -> list[str] | None:
    """Читает кэш, если он существует и не старше ``max_age_sec``."""
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    nodes = data.get("nodes")
    if not isinstance(nodes, list):
        return None
    return [str(item) for item in nodes if isinstance(item, str) and item.strip()]


def _cache_is_fresh(cache_path: Path, max_age_sec: int) -> bool:
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    raw = str(data.get("updated_at", ""))
    if not raw:
        return False
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        return False
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - moment).total_seconds()
    return 0 <= age < max_age_sec


def _write_cache(cache_path: Path, nodes: list[str]) -> None:
    payload = {"updated_at": datetime.now(timezone.utc).isoformat(), "nodes": nodes}
    tmp = cache_path.with_suffix(".json.tmp")
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(cache_path)
    except OSError as exc:
        log.warning("Не удалось сохранить кэш свободных узлов %s: %s", cache_path.name, exc)
        tmp.unlink(missing_ok=True)


def _tcp_filter(
    nodes: list[str],
    timeout: float = TCP_FILTER_TIMEOUT,
    workers: int = TCP_FILTER_WORKERS,
    progress_cb: Callable[[str], None] | None = None,
) -> list[tuple[str, float]]:
    """Параллельный TCP-фильтр: возвращает список живых узлов с RTT.

    ``progress_cb`` вызывается каждые :data:`PROGRESS_EVERY` проверенных
    узлов с живым счётчиком, чтобы карточка UI обновлялась и отбор не
    выглядел зависшим.
    """
    if not nodes:
        return []
    alive: list[tuple[str, float]] = []
    total = len(nodes)
    checked = 0
    with ThreadPoolExecutor(max_workers=min(workers, len(nodes))) as executor:
        futures = [executor.submit(_ping, link, timeout) for link in nodes]
        for future in as_completed(futures):
            checked += 1
            try:
                result = future.result()
            except Exception as exc:  # noqa: BLE001
                log.debug("TCP-фильтр: ошибка — %s", exc)
                result = None
            if result is not None:
                alive.append(result)
            if progress_cb is not None and checked % PROGRESS_EVERY == 0:
                try:
                    progress_cb(
                        f"Шаг 3: сетевой отбор {checked}/{total} (живых: {len(alive)})…"
                    )
                except Exception:  # noqa: BLE001 - сбой UI не роняет отбор
                    log.debug("progress_cb TCP-фильтра завершился ошибкой")
    alive.sort(key=lambda item: item[1])
    return alive


def fetch_and_cache_nodes(
    cache_path: Path,
    force: bool = False,
    max_age_sec: int = 21600,
    sources: tuple[str, ...] | list[str] | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> list[str]:
    """Возвращает список ссылок узлов, обновляя кэш при необходимости.

    * кэш существует, не старше ``max_age_sec`` и ``force=False`` — читаем его;
    * иначе скачиваем источники (недоступный пропускаем с warning): сначала
      приоритетные igareck-списки, при недоборе до ``IGARECK_MIN_CANDIDATES``
      — общие источники; фильтруем валидные ссылки (до ``MAX_RAW_CANDIDATES``),
      прогоняем через 100-поточный TCP-фильтр с живым прогресс-счётчиком и
      сохраняем до ``MAX_CACHE_NODES`` живых узлов.

    Исключений не бросает: при полной недоступности сети возвращает
    устаревший кэш (если он есть) или пустой список.
    """
    cache_path = Path(cache_path)
    if not force and _cache_is_fresh(cache_path, max_age_sec):
        cached = _read_cache(cache_path)
        if cached:
            log.debug("Кэш свободных узлов свежий: %d ссылок", len(cached))
            return cached

    urls = tuple(sources) if sources else FREE_NODE_SOURCES
    # Приоритетные источники igareck/vpn-configs-for-russia (~500-600 узлов,
    # 99% рабочих из РФ) опрашиваются первыми и без обрезки; общие мировые
    # списки подключаются только при недоборе до IGARECK_MIN_CANDIDATES.
    igareck_urls = [u for u in urls if "igareck/vpn-configs-for-russia" in u]
    other_urls = [u for u in urls if u not in igareck_urls]
    collected: list[str] = []
    seen: set[str] = set()
    try:
        with httpx.Client(timeout=FETCH_TIMEOUT, follow_redirects=True) as client:
            def _collect(url_list: list[str]) -> None:
                for url in url_list:
                    if len(collected) >= MAX_RAW_CANDIDATES:
                        return
                    try:
                        response = client.get(url)
                        response.raise_for_status()
                        text = response.text
                    except (httpx.HTTPError, OSError) as exc:
                        log.warning("Источник свободных узлов недоступен (%s): %s", url, exc.__class__.__name__)
                        continue
                    for link in extract_node_links(text):
                        if is_censored_region_node(link):
                            continue
                        if link not in seen:
                            seen.add(link)
                            collected.append(link)
                    if len(collected) >= MAX_RAW_CANDIDATES:
                        log.debug("Достигнут лимит кандидатов %d", MAX_RAW_CANDIDATES)
                        return

            # 1. Приоритетные igareck-списки (до MAX_RAW_CANDIDATES).
            _collect(igareck_urls)
            # 2. Общие источники — только если igareck дал меньше
            #    IGARECK_MIN_CANDIDATES; добираем до MAX_RAW_CANDIDATES.
            if len(collected) < IGARECK_MIN_CANDIDATES:
                _collect(other_urls)
    except OSError as exc:
        log.warning("Не удалось скачать свободные узлы: %s", exc)

    candidates = filter_valid_nodes(collected, limit=MAX_RAW_CANDIDATES)
    log.info("Свободные узлы: собрано %d валидных кандидатов из %d источников", len(candidates), len(urls))

    if progress_cb:
        progress_cb(f"Шаг 3: сетевой отбор живых узлов ({len(candidates)} кандидатов)…")

    # 100-поточный TCP-фильтр (timeout 0.8 с): мёртвые узлы отбрасываются
    # сразу, прогресс-счётчик обновляется каждые PROGRESS_EVERY узлов.
    alive = _tcp_filter(candidates, progress_cb=progress_cb)
    log.info("TCP-фильтр: %d живых узлов из %d кандидатов", len(alive), len(candidates))

    # Сортировка: vmess:// и ss:// из igareck первыми, затем vless:// из igareck,
    # затем остальные живые узлы.
    igareck_vmess_ss = [link for link, _ in alive if link.startswith(("vmess://", "ss://")) and "igareck/vpn-configs-for-russia" in link]
    igareck_vless = [link for link, _ in alive if link.startswith("vless://") and "igareck/vpn-configs-for-russia" in link]
    others = [link for link, _ in alive if link not in igareck_vmess_ss and link not in igareck_vless]
    nodes = igareck_vmess_ss + igareck_vless + others
    if MAX_POOL_SIZE is not None:
        nodes = nodes[:MAX_POOL_SIZE]
    # Кэш держим компактным: не более MAX_CACHE_NODES живых узлов.
    nodes = nodes[:MAX_CACHE_NODES]

    log.info("Свободные узлы: сохранено %d живых узлов (igareck vmess/ss: %d, vless: %d, остальные: %d)",
             len(nodes), len(igareck_vmess_ss), len(igareck_vless), len(others))
    _write_cache(cache_path, nodes)
    return nodes


# ----------------------------------------------------------------------
# Отбор самых быстрых живых узлов
# ----------------------------------------------------------------------
def node_endpoint(link: str) -> tuple[str, int] | None:
    """``(host, port)`` из ссылки узла (vless/ss/socks5), иначе ``None``."""
    try:
        parsed = urlparse(link)
    except ValueError:
        return None
    host = parsed.hostname
    port = parsed.port
    if not host or not port:
        return None
    return host, int(port)


def _ping(link: str, timeout: float) -> tuple[str, float] | None:
    """TCP-доступность узла; возвращает ``(link, rtt_sec)`` или ``None``."""
    endpoint = node_endpoint(link)
    if endpoint is None:
        return None
    host, port = endpoint
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return link, time.monotonic() - started
    except OSError:
        return None


def pick_fastest_nodes(
    nodes: list[str],
    limit: int = 5,
    timeout: float = 1.2,
) -> list[str]:
    """До ``limit`` самых быстрых живых ссылок (параллельный TCP-пинг).

    Сортировка по минимальной задержке RTT; недоступные узлы отбрасываются.

    Балансировка типов: живые узлы делятся на SOCKS5-группу
    (``socks5://``/``socks://``/``socks5h://``) и группу VLESS/SS; в
    выборку берётся по ``limit // 2`` самых быстрых из каждой (при
    ``limit=50`` — по 25), остаток лимита добирается из групп по задержке.
    Иначе свежие SOCKS5-списки с низкими RTT полностью вытесняли бы
    VLESS/SS-узлы (или наоборот) из батч-теста Шага 3.
    """
    if not nodes:
        return []
    workers = min(24, max(1, len(nodes)))
    alive: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_ping, link, timeout) for link in nodes]
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception as exc:  # noqa: BLE001 - пинг не должен ронять отбор
                log.debug("Пинг узла завершился ошибкой: %s", exc)
                continue
            if result is not None:
                alive.append(result)

    alive.sort(key=lambda item: item[1])
    socks = [link for link, _ in alive if is_socks_link(link)]
    others = [link for link, _ in alive if not is_socks_link(link)]
    quota = max(1, limit // 2)
    picked = socks[:quota] + others[:quota]
    if len(picked) < limit:
        # Добираем остаток лимита из обеих групп (каждая уже отсортирована по RTT).
        picked.extend((socks[quota:] + others[quota:])[: limit - len(picked)])
    picked = picked[:limit]
    log.info(
        "Отбор быстрых узлов: %d живых из %d проверенных (socks5: %d, vless/ss: %d)",
        len(alive), len(nodes), len(socks), len(others),
    )
    return picked


def prune_dead_nodes(cache_path: Path, dead_urls: list[str]) -> None:
    """Удаляет не сработавшие узлы из ``free_nodes.json``."""
    cache_path = Path(cache_path)
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return
    if not isinstance(data, dict):
        return
    nodes = data.get("nodes")
    if not isinstance(nodes, list):
        return
    dead_set = set(dead_urls)
    pruned = [node for node in nodes if node not in dead_set]
    if len(pruned) != len(nodes):
        data["nodes"] = pruned
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        _write_cache(cache_path, pruned)
        log.info("prune_dead_nodes: удалено %d мёртвых узлов из %s", len(dead_urls), cache_path.name)


def save_verified_nodes(cache_path: Path, nodes: list[str]) -> None:
    """Сохраняет проверенные живые узлы в ``verified_nodes.json``."""
    cache_path = Path(cache_path)
    payload = {"updated_at": datetime.now(timezone.utc).isoformat(), "nodes": nodes}
    tmp = cache_path.with_suffix(".json.tmp")
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(cache_path)
    except OSError as exc:
        log.warning("Не удалось сохранить verified_nodes %s: %s", cache_path.name, exc)
        tmp.unlink(missing_ok=True)


def load_verified_nodes(cache_path: Path) -> list[str]:
    """Читает проверенные живые узлы из ``verified_nodes.json``."""
    cache_path = Path(cache_path)
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    nodes = data.get("nodes")
    if not isinstance(nodes, list):
        return []
    return [str(item) for item in nodes if isinstance(item, str) and item.strip()]
