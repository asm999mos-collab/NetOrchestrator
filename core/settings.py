"""Настройки приложения (configs/settings.json): резервный туннель, DoH, апдейтер, трей.

Также содержит:
* управление задачей автозапуска Планировщика заданий Windows (schtasks);
* экспорт/импорт настроек и профилей единым JSON-файлом.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

log = logging.getLogger("netorchestrator.settings")

MIXED_PORT = 10808          # локальный mixed-прокси для скриптов пользователя
BYEDPI_PORT_START = 10810   # первый порт диапазона для ciadpi.exe
BYEDPI_PORT_END = 10899

#: Зеркало по умолчанию для «сырых» файлов GitHub.
DEFAULT_GITHUB_MIRROR = "https://raw.githubusercontent.com"


@dataclass
class Settings:
    """Резервный outbound для Шага 3, DoH-сервер, апдейтер баз и поведение трейя."""

    fallback_url: str = ""            # vless://, ss:// или socks5://
    doh_url: str = "https://cloudflare-dns.com/dns-query"
    mixed_port: int = MIXED_PORT
    byedpi_port_start: int = BYEDPI_PORT_START
    byedpi_port_end: int = BYEDPI_PORT_END

    # --- Этап 3: обновление баз IP/доменов -------------------------------
    github_mirror: str = ""           # пустое — официальный raw.githubusercontent.com
    updater_proxy: str = ""           # socks5://host:port или http://host:port
    lists_auto_update: bool = True    # фоновая проверка при старте (раз в 24 ч)

    # --- Этап 3: системный трей ------------------------------------------
    minimize_to_tray: bool = True     # крестик сворачивает в трей

    # --- Этап 4А-2: подавление QUIC ---------------------------------------
    # Для браузерных профилей добавляется отдельный --new блок с
    # десинхронизацией UDP 443, чтобы браузеры не зависали на QUIC
    # (HTTP/3) и мгновенно переключались на TCP TLS.
    block_quic: bool = True

    @property
    def has_fallback(self) -> bool:
        return bool(self.fallback_url.strip())

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Settings":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


# ----------------------------------------------------------------------
# Разбор DoH-URL под схему sing-box 1.11+
# ----------------------------------------------------------------------
def parse_doh_url(url: str) -> dict:
    """Превращает DoH-URL в параметры ``dns.servers[]`` sing-box 1.11+.

    В 1.11+ поле ``server`` — это хост/адрес, а путь задаётся отдельно
    полем ``path``; полный URL в ``server`` больше не принимается.
    """
    url = (url or "").strip() or "https://cloudflare-dns.com/dns-query"
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    server = parsed.hostname or "cloudflare-dns.com"
    port = parsed.port or (443 if scheme in ("https", "h2", "") else 53)
    path = parsed.path or "/dns-query"

    server_type = "https" if scheme in ("https", "h2", "") else "udp"
    entry: dict = {"type": server_type, "server": server, "server_port": port}
    if server_type == "https":
        entry["path"] = path
    return entry


# ----------------------------------------------------------------------
# Разбор резервного URL под схему sing-box 1.11+
# ----------------------------------------------------------------------
def parse_fallback_url(url: str) -> dict | None:
    """Превращает vless/ss/socks5 URL в outbound sing-box **1.11+**.

    Ключевые отличия от устаревшей схемы (до 1.11):

    * транспорт описывается блоком ``"transport": {"type": "ws", ...}``,
      а не полями ``network`` / ``ws_opts``;
    * ``flow`` (``xtls-rprx-vision``) вынесен на уровень outbound;
    * ``tls.reality`` поддерживает ``short_id`` (``sid``) и
      ``handshake.server``;
    * ``utls`` (отпечаток) живёт в ``tls.utls``.

    Возвращает ``None``, если строка не является поддерживаемым URL.
    """
    url = (url or "").strip()
    if not url:
        return None
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()

    if scheme in ("socks", "socks5", "socks5h"):
        return {
            "type": "socks",
            "tag": "fallback",
            "server": parsed.hostname,
            "server_port": parsed.port or 1080,
            "version": "5",
        }

    if scheme == "ss":
        # ss://base64(method:password)@host:port  или  ss://method:password@host:port
        body = url[len("ss://"):]
        userinfo, _, hostinfo = body.rpartition("@")
        if not hostinfo:
            return None
        host, _, port_raw = hostinfo.partition(":")
        try:
            port = int(port_raw)
        except ValueError:
            return None
        import base64

        method, password = "", ""
        try:
            decoded = base64.b64decode(userinfo + "==").decode("utf-8")
            method, _, password = decoded.partition(":")
        except Exception:  # noqa: BLE001
            method, _, password = userinfo.partition(":")
        
        # Разрешаем только AEAD / 2022 методы, поддерживаемые sing-box 1.14+
        supported_methods = {
            "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"
        }
        if method and method not in supported_methods:
            raise ValueError(f"Unsupported SS method for sing-box 1.14+: {method}")
        
        return {
            "type": "shadowsocks",
            "tag": "fallback",
            "method": method,
            "password": password,
            "server": host,
            "server_port": port,
        }

    if scheme == "vless":
        return _parse_vless(url, parsed)

    if scheme == "vmess":
        return _parse_vmess(url)

    return None


def _parse_vless(url: str, parsed) -> dict | None:
    """VLESS outbound по схеме sing-box 1.11+."""
    if "@" not in url:
        return None
    # Фрагмент (#имя профиля) отбрасываем до разбора query: иначе он
    # прилипает к последнему параметру и портится, например, Host-заголовок.
    url = url.split("#", 1)[0]
    userinfo, hostinfo = url.split("@", 1)
    hostpart, _, query = hostinfo.partition("?")
    host, _, port_raw = hostpart.rpartition(":")
    try:
        port = int(port_raw)
    except ValueError:
        return None

    params = _parse_query(query)

    outbound: dict = {
        "type": "vless",
        "tag": "fallback",
        "uuid": userinfo,
        "server": host,
        "server_port": port,
        "packet_encoding": params.get("packet_encoding", "xudp" if params.get("flow") else ""),
    }
    if not outbound["packet_encoding"]:
        outbound.pop("packet_encoding")

    # flow (xtls-rprx-vision) — верхний уровень outbound в 1.11+.
    flow = params.get("flow", "").strip()
    if flow:
        # sing-box 1.14 падает с "FATAL: unsupported flow: xtls-rprx-vision-udp443"
        # при Xray-специфичном flow. Нормализуем в нативно поддерживаемый.
        if flow == "xtls-rprx-vision-udp443":
            flow = "xtls-rprx-vision"
        elif flow != "xtls-rprx-vision":
            raise ValueError(f"Unsupported VLESS flow for sing-box 1.14+: {flow}")
        outbound["flow"] = flow

    security = (params.get("security") or "none").lower()
    if security in ("tls", "reality", "xtls"):
        tls: dict = {
            "enabled": True,
            "server_name": params.get("sni") or params.get("peer") or host,
            "insecure": params.get("allowInsecure", "0") in ("1", "true"),
        }
        alpn = params.get("alpn", "").strip()
        if alpn:
            tls["alpn"] = [item for item in alpn.split(",") if item]

        fingerprint = params.get("fp", "").strip()
        if fingerprint:
            tls["utls"] = {"enabled": True, "fingerprint": fingerprint}

        if security == "reality":
            # sing-box декодирует public_key как raw-base64 (без выравнивания):
            # хвостовой «=» из ссылок GitHub-списков даёт FATAL
            # "decode public_key: illegal base64 data" — снимаем выравнивание.
            public_key = params.get("pbk", "").strip().rstrip("=")
            reality: dict = {"enabled": True, "public_key": public_key}
            short_id = params.get("sid", "").strip()
            if short_id:
                reality["short_id"] = short_id
            handshake = params.get("spx", "").strip()
            if handshake:
                reality["handshake"] = {"server": handshake}
            reality_version = params.get("spxver", "").strip()
            if reality_version:
                reality["version"] = reality_version
            tls["reality"] = reality

        outbound["tls"] = tls

    # Проверка encryption: sing-box 1.14 требует "none" или пустое значение.
    encryption = (params.get("encryption") or "none").strip()
    if encryption and encryption != "none":
        raise ValueError(f"Unsupported VLESS encryption for sing-box 1.14+: {encryption}")

    transport = _build_transport(params)
    if transport is not None:
        outbound["transport"] = transport

    return outbound


def _parse_vmess(url: str) -> dict | None:
    """VMess outbound по схеме sing-box 1.11+ (V2RayN формат).

    Ожидаемый формат: ``vmess://<base64_json>``.
    Base64 декодируется с автодобавлением ``=`` для выравнивания.
    Поддерживаются транспорты: tcp, ws, grpc, http, "" (пустой).
    """
    import base64
    import json

    if not url.startswith("vmess://"):
        return None

    # Извлекаем base64-часть после схемы.
    b64_part = url[len("vmess://"):].strip()
    if not b64_part:
        return None

    # Декодируем base64 с автодобавлением выравнивания.
    padding = "=" * (-len(b64_part) % 4)
    try:
        decoded = base64.b64decode(b64_part + padding).decode("utf-8")
        data = json.loads(decoded)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Invalid vmess:// base64 or JSON: {exc}") from exc

    # Обязательные поля.
    add = data.get("add", "").strip()
    port = data.get("port")
    id_ = data.get("id", "").strip()
    if not add or not port or not id_:
        raise ValueError("vmess:// missing required fields: add, port, or id")

    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"vmess:// invalid port: {port}") from exc

    # Разрешённые транспорты.
    net = (data.get("net") or "").strip().lower()
    supported_transports = {"tcp", "ws", "grpc", "http", ""}
    if net not in supported_transports:
        raise ValueError(f"Unsupported vmess transport for sing-box 1.14+: {net}")

    outbound: dict = {
        "type": "vmess",
        "tag": "fallback",
        "uuid": id_,
        "security": data.get("scy", "auto"),
        "alter_id": int(data.get("aid", 0)),
        "server": add,
        "server_port": port,
    }

    # TLS (если tls == "tls").
    tls_enabled = (data.get("tls") or "").strip().lower() == "tls"
    if tls_enabled:
        tls: dict = {
            "enabled": True,
            "server_name": data.get("sni") or data.get("host") or add,
            "insecure": False,
        }
        fingerprint = (data.get("fp") or "").strip()
        if fingerprint:
            tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
        outbound["tls"] = tls

    # Транспорт (если не tcp и не пустой).
    if net and net != "tcp":
        transport = _build_transport({
            "type": net,
            "path": data.get("path", ""),
            "host": data.get("host", ""),
            "serviceName": data.get("path", ""),  # для grpc
        })
        if transport is not None:
            outbound["transport"] = transport

    return outbound


def _build_transport(params: dict) -> dict | None:
    """Блок ``transport`` sing-box 1.11+ (вместо network/ws_opts)."""
    net = (params.get("type") or params.get("network") or "tcp").lower()
    
    # Проверка поддерживаемых типов транспорта для sing-box 1.14+.
    # Отклоняем xhttp, splithttp, kcp, quic и другие неподдерживаемые.
    supported_transports = {"tcp", "raw", "ws", "websocket", "grpc", "http", "h2", ""}
    if net not in supported_transports:
        raise ValueError(f"Unsupported VLESS transport for sing-box 1.14+: {net}")
    
    if net in ("tcp", "raw", ""):
        # tcp/raw — транспорт по умолчанию, блок не нужен.
        if net == "tcp":
            return None
        return {"type": "raw"}

    if net == "ws":
        transport: dict = {"type": "ws", "path": params.get("path", "/") or "/"}
        host = params.get("host", "").strip()
        if host:
            transport["headers"] = {"Host": host}
        if params.get("max_early_data"):
            transport["max_early_data"] = _as_int(params.get("max_early_data"))
        if params.get("early_data_header_name"):
            transport["early_data_header_name"] = params["early_data_header_name"]
        return transport

    if net == "grpc":
        return {"type": "grpc", "service_name": params.get("serviceName", params.get("service_name", ""))}

    if net in ("http", "h2"):
        transport = {"type": "http", "host": [h for h in params.get("host", "").split(",") if h]}
        if params.get("path"):
            transport["path"] = params["path"]
        return transport

    if net == "quic":
        return {
            "type": "quic",
            "brutal_enabled": False,
            "alpn": [a for a in params.get("alpn", "").split(",") if a],
        }

    if net == "websocket":  # алиас
        return _build_transport({**params, "type": "ws"})

    log.debug("Неизвестный тип транспорта VLESS %r — использую tcp", net)
    return None


def _parse_query(query: str) -> dict[str, str]:
    """Разбирает query-строку URL, поддерживая повторяющиеся ключи.

    Значения.percent-декодируются: в реальных VLESS-ссылках путь WebSocket
    приходит как ``path=%2Fws``, и без декодирования sing-box получил бы
    буквальный «%2Fws» вместо «/ws».
    """
    params: dict[str, str] = {}
    for pair in query.split("&"):
        if not pair or "=" not in pair:
            continue
        key, _, value = pair.partition("=")
        params[unquote(key.strip())] = unquote(value.strip())
    return params


def _as_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class SettingsStore:
    """Чтение/запись settings.json с блокировкой."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._lock = threading.RLock()
        self._settings = Settings()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def value(self) -> Settings:
        with self._lock:
            return Settings(**self._settings.to_dict())

    def load(self) -> Settings:
        with self._lock:
            if self._path.exists():
                try:
                    self._settings = Settings.from_dict(json.loads(self._path.read_text(encoding="utf-8")))
                except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
                    log.error("Настройки повреждены (%s), использую значения по умолчанию", exc)
                    self._settings = Settings()
            return self.value

    def save(self, **changes) -> Settings:
        with self._lock:
            current = self._settings.to_dict()
            current.update({k: v for k, v in changes.items() if v is not None})
            self._settings = Settings.from_dict(current)
            tmp = self._path.with_suffix(".json.tmp")
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                tmp.write_text(json.dumps(self._settings.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
                tmp.replace(self._path)
            except OSError as exc:
                log.error("Не удалось сохранить настройки: %s", exc)
            finally:
                tmp.unlink(missing_ok=True)
            return self.value


# ----------------------------------------------------------------------
# Этап 4А-2: автозапуск через Планировщик заданий Windows (schtasks)
# ----------------------------------------------------------------------
#: Имя задачи в Планировщике заданий.
AUTOSTART_TASK_NAME = "NetOrchestrator"

#: subprocess.CREATE_NO_WINDOW — консоль schtasks не мигает окном.
CREATE_NO_WINDOW = 0x08000000


def autostart_target() -> str:
    """Команда, которую Планировщик запустит при входе в Windows.

    * Frozen-сборка (PyInstaller): просто путь к ``sys.executable``.
    * Запуск из исходников: ``.venv\\Scripts\\pythonw.exe main.py`` рядом
      с каталогом проекта (pythonw — без консольного окна).
    """
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    base_dir = Path(__file__).resolve().parent.parent
    pythonw = base_dir / ".venv" / "Scripts" / "pythonw.exe"
    main_py = base_dir / "main.py"
    interpreter = pythonw if pythonw.is_file() else Path(sys.executable)
    return f'"{interpreter}" "{main_py}"'


def build_autostart_create_args() -> list[str]:
    """Аргументы ``schtasks /create`` для задачи автозапуска при входе."""
    return [
        "schtasks",
        "/create",
        "/tn", AUTOSTART_TASK_NAME,
        "/tr", autostart_target(),
        "/sc", "onlogon",
        "/rl", "highest",
        "/f",
    ]


def build_autostart_delete_args() -> list[str]:
    """Аргументы ``schtasks /delete`` для удаления задачи автозапуска."""
    return ["schtasks", "/delete", "/tn", AUTOSTART_TASK_NAME, "/f"]


def build_autostart_query_args() -> list[str]:
    """Аргументы ``schtasks /query`` для проверки наличия задачи."""
    return ["schtasks", "/query", "/tn", AUTOSTART_TASK_NAME]


def _run_schtasks(args: list[str]) -> subprocess.CompletedProcess:
    """Запуск schtasks скрыто, без блокировки UI (вызывается из фонового потока)."""
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
        timeout=30,
    )


def enable_autostart() -> tuple[bool, str]:
    """Создаёт задачу автозапуска с правами администратора. Возвращает (ok, сообщение)."""
    try:
        result = _run_schtasks(build_autostart_create_args())
    except (OSError, subprocess.SubprocessError) as exc:
        log.error("Не удалось создать задачу автозапуска: %s", exc)
        return False, f"Не удалось создать задачу автозапуска: {exc}"
    if result.returncode == 0:
        log.info("Автозапуск включён (задача «%s»)", AUTOSTART_TASK_NAME)
        return True, "Автозапуск включён: NetOrchestrator запустится при входе в Windows"
    details = (result.stderr or result.stdout or "").strip()
    log.error("schtasks /create вернул код %s: %s", result.returncode, details)
    return False, f"Планировщик отклонил задачу автозапуска: {details or f'код {result.returncode}'}"


def disable_autostart() -> tuple[bool, str]:
    """Удаляет задачу автозапуска. Возвращает (ok, сообщение)."""
    try:
        result = _run_schtasks(build_autostart_delete_args())
    except (OSError, subprocess.SubprocessError) as exc:
        log.error("Не удалось удалить задачу автозапуска: %s", exc)
        return False, f"Не удалось удалить задачу автозапуска: {exc}"
    if result.returncode == 0:
        log.info("Автозапуск выключен (задача «%s» удалена)", AUTOSTART_TASK_NAME)
        return True, "Автозапуск выключен: задача удалена из Планировщика"
    details = (result.stderr or result.stdout or "").strip()
    log.error("schtasks /delete вернул код %s: %s", result.returncode, details)
    return False, f"Планировщик не удалил задачу: {details or f'код {result.returncode}'}"


#: Маркеры «задача не найдена» в выводе schtasks (ru/en локали).
_TASK_MISSING_MARKERS: tuple[str, ...] = (
    "не найден",
    "не удается найти",
    "не удаётся найти",
    "не может быть найден",
    "cannot find",
    "not found",
    "не удалось найти",
)


def is_autostart_enabled() -> bool | None:
    """Задача автозапуска присутствует в Планировщике.

    * ``True`` — задача существует;
    * ``False`` — задачи нет (код возврата ``1`` с текстом об отсутствии);
    * ``None`` — системная ошибка выполнения schtasks: состояние неизвестно,
      вызывающий код (SettingsDialog) не должен сбрасывать галочку.
    """
    try:
        result = _run_schtasks(build_autostart_query_args())
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("Проверка задачи автозапуска не удалась: %s", exc)
        return None
    if result.returncode == 0:
        return True
    output = f"{result.stdout or ''} {result.stderr or ''}".lower()
    if result.returncode == 1 and any(marker in output for marker in _TASK_MISSING_MARKERS):
        return False
    log.debug("schtasks /query вернул код %s: %s", result.returncode, output.strip())
    return None


# ----------------------------------------------------------------------
# Этап 4А-2: экспорт/импорт настроек и профилей единым JSON-файлом
# ----------------------------------------------------------------------
#: Версия формата файла экспорта.
EXPORT_VERSION = 1


def build_export_payload(settings: Settings, profiles: list[dict]) -> dict:
    """Единый файл экспорта: ``{"version": 1, "settings": ..., "profiles": ...}``.

    ``profiles`` — список словарей (результат :meth:`Profile.to_dict`).
    """
    return {
        "version": EXPORT_VERSION,
        "settings": settings.to_dict(),
        "profiles": {"profiles": list(profiles)},
    }


def parse_import_payload(data: object) -> tuple[Settings, list[dict]]:
    """Валидирует структуру JSON-экспорта и возвращает (Settings, профили).

    Бросает ``ValueError`` с человекочитаемым сообщением, если файл повреждён
    или имеет неподдерживаемую версию.
    """
    if not isinstance(data, dict):
        raise ValueError("Файл не является JSON-объектом")
    version = data.get("version")
    if version != EXPORT_VERSION:
        raise ValueError(f"Неподдерживаемая версия файла экспорта: {version!r} (ожидается {EXPORT_VERSION})")
    settings_data = data.get("settings")
    if not isinstance(settings_data, dict):
        raise ValueError("В файле отсутствует блок «settings»")
    profiles_data = data.get("profiles")
    if isinstance(profiles_data, list):
        profile_items = profiles_data
    elif isinstance(profiles_data, dict) and isinstance(profiles_data.get("profiles"), list):
        profile_items = profiles_data["profiles"]
    else:
        raise ValueError("В файле отсутствует блок «profiles»")
    if not all(isinstance(item, dict) for item in profile_items):
        raise ValueError("Профили должны быть списком объектов JSON")
    return Settings.from_dict(settings_data), profile_items


def export_settings_file(path: Path, settings: Settings, profiles: list[dict]) -> Path:
    """Сохраняет настройки и профили в единый JSON-файл экспорта."""
    payload = build_export_payload(settings, profiles)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    log.info("Настройки экспортированы в %s", target)
    return target


def import_settings_file(path: Path) -> tuple[Settings, list[dict]]:
    """Читает и валидирует файл экспорта. Бросает ``ValueError``/``OSError``."""
    source = Path(path)
    data = json.loads(source.read_text(encoding="utf-8"))
    settings, profile_items = parse_import_payload(data)
    log.info("Импортировано настроек + %d профилей из %s", len(profile_items), source)
    return settings, profile_items