"""Генерация конфига sing-box (configs/sing-box.json) под схему **1.14+**.

Один процесс sing-box поднимает:

* ``mixed``-inbound (SOCKS5 + HTTP) на ``127.0.0.1:10808`` для скриптов
  пользователя — он есть **всегда**;
* ``tun``-inbound с ``auto_route`` — только если у активных профилей на
  движке ``singbox`` указаны имена процессов: тогда трафик этих .exe
  перехватывается и маршрутизируется по ``process_name``;
* маршрутизацию доменов активных профилей: через локальный SOCKS5 порт
  соответствующего ``ciadpi.exe`` (движок byedpi) либо через резервный
  outbound (движок singbox);
* локальные ``rule_set`` из баз IP/CIDR и доменов, обновляемых апдейтером.

Отличия от конфига «до 1.11», которые здесь учтены:

* в ``dns.rules`` нет ссылок на необъявленные ``rule_set`` (например
  ``geosite-telegram``) — вместо них явные ``domain_suffix``;
* DoH-резолвер не детурится в ``block`` (иначе получался цикл: DNS нужен,
  чтобы достучаться до сервера, который нужен, чтобы достучаться до DNS);
* транспорт VLESS описан блоком ``transport``, а не ``network``/``ws_opts``.

Отличия от конфига «до 1.14» (sing-box 1.14.11 падает с FATAL без них):

* ``route.default_domain_resolver`` обязателен: без него резолв исходящих
  подключений (direct/proxy/byedpi-*) запрещён начиная с 1.12 и удалён в
  1.14 — указываем тег локального DNS-сервера из ``dns.servers``;
* ``dns.independent_cache`` удалён из схемы 1.14 — кэш теперь всегда
  независимый, поле только даёт WARN и будет удалено в 1.16;
* поле ``server`` в ``route.rules`` удалено в 1.14 (FATAL: unknown field) —
  выбор DNS-сервера для доменов задаётся только записями ``dns.rules``;
* в ``dns.servers`` нет ``"detour": "direct"``: direct-outbound пуст, и
  детур в него — FATAL ``detour to an empty direct outbound makes no
  sense``. DoH детурится только в резервный outbound, а без него получает
  IP-адрес вместо доменного имени (иначе FATAL ``missing domain resolver
  for domain server address``).
"""

from __future__ import annotations

import json
import logging
import socket
import sys
from pathlib import Path

from .profiles import ENGINE_BYEDPI, ENGINE_SINGBOX, ENGINE_ZAPRET, Profile
from .settings import Settings, parse_doh_url, parse_fallback_url
from .updater import RouteLists

log = logging.getLogger("netorchestrator.singbox")

MIXED_TAG = "mixed-in"
TUN_TAG = "tun-in"
DIRECT_TAG = "direct"
BLOCK_TAG = "block"
FALLBACK_TAG = "fallback"
DNS_TAG = "remote-doh"
LOCAL_DNS_TAG = "local-dns"

#: Адреса TUN-интерфейса (документированный диапазон sing-box).
TUN_ADDRESS = ("172.19.0.1/30", "fdfe:dcba:9876::1/126")
TUN_INTERFACE = "NetOrch"

#: IP DoH-сервера на случай, когда резервного outbound нет.
#: Доменное имя в ``dns.servers[].server`` sing-box 1.14+ резолвит через
#: ``domain_resolver``; без детура и без резервного туннеля резолвить нечем —
#: процесс падает с ``missing domain resolver for domain server address``.
#: Литеральный IP этого требования не создаёт.
DOH_FALLBACK_IP = "1.1.1.1"

#: Куда направить трафик из баз IP/CIDR.
IPSET_RULESET_PREFIX = "ipset-"
DOMAIN_RULESET_PREFIX = "domain-"

#: Максимум записей в одном сгенерированном rule-set (защита от гигантских файлов).
MAX_RULESET_ENTRIES = 200_000


def is_port_free(host: str, port: int) -> bool:
    """Порт свободен, если его можно забиндить и на нём никто не слушает.

    На Windows ``SO_REUSEADDR`` позволяет забиндить порт, который уже занят
    другим процессом, — проверка переставала работать. Поэтому биндим без
    ``SO_REUSEADDR`` и дополнительно проверяем через ``connect_ex``.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False

    # Бинд прошёл — значит порт наш. Убеждаемся, что его никто не слушает.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.2)
        return probe.connect_ex((host, port)) != 0


def allocate_port(host: str, start: int, end: int, used: set[int] | None = None) -> int | None:
    """Первый свободный порт в диапазоне ``[start, end]``."""
    used = used or set()
    for port in range(start, end + 1):
        if port in used:
            continue
        if is_port_free(host, port):
            return port
    return None


# ----------------------------------------------------------------------
# Вспомогательные конструкторы секций
# ----------------------------------------------------------------------
def _is_ip_address(host: str) -> bool:
    """Строка — литеральный IPv4/IPv6 адрес (а не доменное имя)."""
    try:
        socket.inet_pton(socket.AF_INET, host)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return True
    except OSError:
        return False


def _dns_section(settings: Settings, fallback_ready: bool) -> dict:
    """Секция ``dns`` без ссылок на необъявленные rule_set.

    sing-box 1.14+ запрещает ``"detour": "direct"`` в ``dns.servers``:
    direct-outbound пуст, и детур в него — бессмысленный цикл
    (FATAL: ``detour to an empty direct outbound makes no sense``).
    Поэтому локальный DNS-сервер идёт вообще без ``detour``.

    DoH-резолвер детурится только в резервный outbound:

    * ``fallback_ready == True`` — ``detour`` на ``FALLBACK_TAG``; домен
      ``cloudflare-dns.com`` резолвится через туннель, детур обязателен;
    * ``fallback_ready == False`` — детура нет, а значит и резолвера для
      доменного имени сервера нет: подставляем IP ``DOH_FALLBACK_IP``,
      иначе FATAL ``missing domain resolver for domain server address``.
    """
    doh = parse_doh_url(settings.doh_url)
    if fallback_ready:
        doh_server = {"tag": DNS_TAG, **doh, "detour": FALLBACK_TAG}
    else:
        # Домен без детура и без domain_resolver процесс не поднимет.
        server = doh["server"] if _is_ip_address(doh["server"]) else DOH_FALLBACK_IP
        if server != doh["server"]:
            log.info(
                "DoH %s без резервного outbound: резолв недоступен, использую IP %s",
                doh["server"], server,
            )
        doh_server = {"tag": DNS_TAG, **doh, "server": server}
    # Без detour: direct-outbound пуст, детур в него — FATAL в 1.14+.
    local_server = {"tag": LOCAL_DNS_TAG, "type": "udp", "server": "8.8.8.8"}

    return {
        "servers": [doh_server, local_server],
        # Явные домены вместо rule_set: "geosite-telegram" — такой набор
        # в конфиге не объявлен и sing-box 1.11+ на нём падает.
        "rules": [],
        "final": LOCAL_DNS_TAG,
        # independent_cache удалён в sing-box 1.14: кэш DNS всегда
        # независимый, поле только даёт WARN о deprecated.
        "reverse_mapping": True,
    }


def _mixed_inbound(settings: Settings) -> dict:
    return {
        "type": "mixed",
        "tag": MIXED_TAG,
        "listen": "127.0.0.1",
        "listen_port": settings.mixed_port,
    }


def _tun_inbound() -> dict:
    """TUN-inbound для маршрутизации по именам процессов."""
    return {
        "type": "tun",
        "tag": TUN_TAG,
        "interface_name": TUN_INTERFACE,
        "address": list(TUN_ADDRESS),
        "mtu": 9000,
        "auto_route": True,
        "strict_route": False,
        "stack": "system",
    }


def _is_admin() -> bool:
    """Запущен ли процесс с правами администратора (Windows).

    На не-Windows системах считаем, что админ есть (для тестов/разработки).
    """
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:  # noqa: BLE001
        return False


def _byedpi_outbound(profile: Profile) -> dict:
    return {
        "type": "socks",
        "tag": byedpi_tag(profile),
        "server": "127.0.0.1",
        "server_port": profile.local_port,
        "version": "5",
    }


def byedpi_tag(profile: Profile) -> str:
    return f"byedpi-{profile.id[:6]}"


# ----------------------------------------------------------------------
# Локальные rule_set из баз апдейтера
# ----------------------------------------------------------------------
def write_rule_sets(lists: RouteLists | None, ruleset_dir: Path) -> list[dict]:
    """Генерирует локальные rule-set JSON и возвращает их описания для ``route``."""
    if lists is None:
        return []
    ruleset_dir = Path(ruleset_dir)
    ruleset_dir.mkdir(parents=True, exist_ok=True)

    declarations: list[dict] = []
    for path in lists.ipset_files:
        entries = _read_cidrs(path)
        if not entries:
            continue
        tag = IPSET_RULESET_PREFIX + path.stem
        if _write_rule_set(ruleset_dir, tag, {"ip_cidr": entries}):
            declarations.append(_local_ruleset(tag, ruleset_dir / f"{tag}.json"))

    for name, path in sorted(lists.domains.items()):
        entries = _read_domains(path)
        if not entries:
            continue
        tag = DOMAIN_RULESET_PREFIX + name
        if _write_rule_set(ruleset_dir, tag, {"domain_suffix": entries}):
            declarations.append(_local_ruleset(tag, ruleset_dir / f"{tag}.json"))

    return declarations


def _local_ruleset(tag: str, path: Path) -> dict:
    return {"type": "local", "format": "source", "tag": tag, "path": str(path)}


def _write_rule_set(ruleset_dir: Path, tag: str, payload: dict) -> bool:
    path = ruleset_dir / f"{tag}.json"
    document = {"version": 3, "rules": [payload]}
    tmp = path.with_suffix(".json.tmp")
    try:
        tmp.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:
        log.error("Не удалось записать rule-set %s: %s", path.name, exc)
        tmp.unlink(missing_ok=True)
        return False
    return True


def _read_cidrs(path: Path) -> list[str]:
    """Читает список IP/CIDR (по строке на запись, ``#`` — комментарий)."""
    return _read_lines(path, validate=_is_cidr)


def _read_domains(path: Path) -> list[str]:
    """Читает список доменов, отбрасывая include/regexp-строки v2fly-формата."""
    def keep(line: str) -> bool:
        if line.startswith(("include:", "regexp:", "@@", "#", "!", "-")):
            return False
        for prefix in ("domain:", "full:", "keyword:", "domain_suffix:"):
            if line.startswith(prefix):
                line = line[len(prefix):]
                break
        return bool(line) and " " not in line

    return _read_lines(path, validate=keep)


def _read_lines(path: Path, validate) -> list[str]:
    path = Path(path)
    if not path.is_file():
        return []
    result: list[str] = []
    seen: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.warning("Не удалось прочитать %s: %s", path.name, exc)
        return []

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not validate(line):
            continue
        if line in seen:
            continue
        seen.add(line)
        result.append(line)
        if len(result) >= MAX_RULESET_ENTRIES:
            log.warning("Список %s обрезан на %d записях", path.name, MAX_RULESET_ENTRIES)
            break
    return result


def _is_cidr(line: str) -> bool:
    head = line.split("/", 1)[0]
    return head.count(".") == 3 and all(part.isdigit() and 0 <= int(part) <= 255 for part in head.split("."))


# ----------------------------------------------------------------------
# Сборка конфига
# ----------------------------------------------------------------------
def build_config(
    profiles: list[Profile],
    settings: Settings,
    lists: RouteLists | None = None,
    ruleset_dir: Path | None = None,
) -> dict:
    """Собирает JSON-конфиг sing-box 1.14+ под текущий набор активных профилей."""
    active = [p for p in profiles if p.enabled]

    outbounds: list[dict] = [
        {"type": "direct", "tag": DIRECT_TAG},
        {"type": BLOCK_TAG, "tag": BLOCK_TAG},
    ]
    used_tags: set[str] = {DIRECT_TAG, BLOCK_TAG}
    used_ports: set[int] = set()

    def add_outbound(outbound: dict) -> bool:
        if outbound["tag"] in used_tags:
            return False
        used_tags.add(outbound["tag"])
        outbounds.append(outbound)
        return True

    # --- резервный outbound (создаём первым: на него ссылаются правила) ----
    fallback_ready = False
    fallback_url = (settings.fallback_url or "").strip()
    if not fallback_url:
        # Глобальный fallback пуст: берём сохранённый рабочий бесплатный
        # сервер из активных singbox-профилей (Шаг 3 автопула).
        for profile in active:
            if profile.active_engine == ENGINE_SINGBOX and (profile.fallback_url or "").strip():
                fallback_url = profile.fallback_url.strip()
                log.info(
                    "Глобальный fallback пуст — использую сохранённый сервер профиля %r",
                    profile.name,
                )
                break
    if fallback_url:
        fallback = parse_fallback_url(fallback_url)
        if fallback is None:
            log.warning("Резервный URL не распознан: %s", fallback_url)
        else:
            fallback_ready = add_outbound(fallback)
    if not fallback_ready:
        # Шага 3 без резервного сервера быть не может — честно блокируем трафик.
        log.info("Резервный outbound не настроен — домены sing-box пойдут в block")

    tunnel_tag = FALLBACK_TAG if fallback_ready else BLOCK_TAG

    def profile_outbound(profile: Profile) -> str | None:
        """Tag outbound для профиля; создаёт socks-outbound для byedpi."""
        if profile.active_engine == ENGINE_BYEDPI:
            if not profile.local_port or profile.local_port in used_ports:
                log.debug("Профиль %r: порт ByeDPI не выдан — маршрут пропущен", profile.name)
                return None
            used_ports.add(profile.local_port)
            tag = byedpi_tag(profile)
            add_outbound(_byedpi_outbound(profile))
            return tag
        if profile.active_engine == ENGINE_SINGBOX:
            return tunnel_tag
        return None

    rules: list[dict] = []
    dns_rules: list[dict] = []

    # --- маршруты по именам процессов (для них нужен TUN-inbound) ---------
    # Листый импорт: process_manager импортирует singbox (цикл).
    from .process_manager import TELEGRAM_DC_CIDRS, is_telegram_profile

    # Telegram-профиль НЕ получает tun-inbound и process_name-маршрут:
    # Telegram Desktop использует SOCKS5 127.0.0.1:10808 (mixed), а правило
    # ip_cidr -> FALLBACK_TAG ниже уже направляет весь его MTProto-трафик в
    # туннель. Одновременный tun (auto_route) и SOCKS5 вызывают петлю
    # маршрутизации (трафик туннеля снова перехватывается TUN).
    process_profiles = [
        p for p in active
        if p.active_engine == ENGINE_SINGBOX and p.processes and not is_telegram_profile(p)
    ]
    for profile in process_profiles:
        tag = profile_outbound(profile)
        if tag is None:
            continue
        rules.append({"process_name": list(profile.processes), "outbound": tag})

    # --- маршруты по доменам ---------------------------------------------
    for profile in active:
        domains = [d for d in profile.domains if d]
        if not domains:
            continue
        # Telegram Desktop через SOCKS5 127.0.0.1:10808 отправляет MTProto
        # пакеты напрямую на IP дата-центров (149.154.160.0/20 и др.) без
        # доменного имени — domain_suffix/process_name их не ловят. При
        # готовом fallback добавляем ip_cidr-маршрут в туннель.
        if is_telegram_profile(profile) and fallback_ready:
            # ip_cidr-правило для Telegram ставим в самое начало rules,
            # чтобы ни одно другое правило (domain_suffix, direct) не перехватило
            # соединения Telegram Desktop по IP-адресам в direct.
            rules.insert(0, {"ip_cidr": list(TELEGRAM_DC_CIDRS), "outbound": FALLBACK_TAG})
        # zapret-профили трафик не туннелируют: winws.exe перехватывает
        # пакеты сам. Но браузер через 127.0.0.1:10808 (mixed-inbound)
        # получил бы отравленные DNS-ответы от UDP 8.8.8.8 — поэтому
        # домены явно направляются в DIRECT, а их резолв — в DoH (1.1.1.1).
        if profile.active_engine == ENGINE_ZAPRET:
            rules.append({"domain_suffix": domains, "outbound": DIRECT_TAG})
            dns_rules.append({"domain_suffix": domains, "server": DNS_TAG})
            continue
        tag = profile_outbound(profile)
        if tag is None:
            continue
        rule: dict = {"domain_suffix": domains, "outbound": tag}
        # Домены туннеля резолвим через внешний DoH, иначе их «отравят» локально.
        # В sing-box 1.14+ поле server в route.rules удалено (FATAL): выбор
        # DNS-сервера задаётся только в dns.rules — там и направляем на DoH.
        if tag == FALLBACK_TAG:
            dns_rules.append({"domain_suffix": domains, "server": DNS_TAG})
        rules.append(rule)

    # --- базы IP/CIDR и доменов из configs/lists/ -------------------------
    if lists is not None and fallback_ready:
        for path in lists.ipset_files:
            if path.is_file():
                rules.append({"rule_set": IPSET_RULESET_PREFIX + path.stem, "outbound": FALLBACK_TAG})
        for name, path in sorted(lists.domains.items()):
            if path.is_file():
                tag = DOMAIN_RULESET_PREFIX + name
                # server в route.rules удалён в 1.14 — резолв rule-set'а
                # доменов задаётся соответствующей записью в dns.rules.
                rules.append({"rule_set": tag, "outbound": FALLBACK_TAG})
                dns_rules.append({"rule_set": tag, "server": DNS_TAG})

    # --- inbounds ----------------------------------------------------------
    inbounds: list[dict] = [_mixed_inbound(settings)]
    if process_profiles:
        if _is_admin():
            inbounds.append(_tun_inbound())
            log.info(
                "Добавлен tun-inbound: маршрутизация по процессам %s",
                ", ".join(sorted({p for profile in process_profiles for p in profile.processes})),
            )
        else:
            log.info(
                "Права администратора отсутствуют — tun-inbound пропущен, "
                "процессы %s пойдут через mixed 127.0.0.1:%d",
                ", ".join(sorted({p for profile in process_profiles for p in profile.processes})),
                settings.mixed_port,
            )

    dns: dict = _dns_section(settings, fallback_ready)
    if dns_rules:
        dns["rules"] = dns_rules

    config: dict = {
        "log": {"level": "warn", "timestamp": True},
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": DIRECT_TAG,
            "auto_detect_interface": True,
            # Обязательное поле схемы 1.12+: без него sing-box 1.14+
            # завершается с FATAL — резолв исходящих подключений запрещён.
            # Указываем тег локального DNS-сервера из dns.servers.
            "default_domain_resolver": LOCAL_DNS_TAG,
        },
    }

    if ruleset_dir is not None:
        declarations = write_rule_sets(lists, ruleset_dir)
        # Мёртвые декларации не объявляем: rule_set, на который не ссылается
        # ни одно правило (например, при fallback_ready == False), только
        # засоряет sing-box.json.
        referenced = {rule.get("rule_set") for rule in rules if rule.get("rule_set")}
        used = [decl for decl in declarations if decl["tag"] in referenced]
        if used:
            config["route"]["rule_set"] = used

    return config


def write_config(path: Path, config: dict) -> Path:
    """Атомарно пишет конфиг sing-box на диск."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)
    return path