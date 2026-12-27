"""Автообновление баз IP/CIDR и доменов из публичных GitHub-репозиториев.

Списки кладутся в ``configs/lists/``:

* ``configs/lists/ipset/<name>.cidr``   — сети, для ``winws.exe --ipset=...``
  и локальных ``rule_set`` sing-box;
* ``configs/lists/domains/<name>.txt``  — домены, для ``rule_set`` sing-box.

Гарантиии безопасности данных:

* перед перезаписью файла создаётся бэкап ``<name>.bak``;
* при ошибке сети, пустом или «сломанном» ответе файл откатывается на ``.bak``;
* ни одна из этих ошибок не пробрасывается наружу — только предупреждение
  в статус-бар через колбэк ``on_message``.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import httpx

from .settings import DEFAULT_GITHUB_MIRROR, SettingsStore

log = logging.getLogger("netorchestrator.updater")

#: Интервал фоновой проверки обновлений.
UPDATE_INTERVAL = timedelta(hours=24)

#: Таймаут одной загрузки, секунд.
DOWNLOAD_TIMEOUT = 30.0

#: Минимальное число осмысленных строк, чтобы считать файл валидным.
MIN_ENTRIES = 5

#: Публичные GitHub-источники (проверялись на доступность).
_RAW = "https://raw.githubusercontent.com"

IPSET_DIR = "ipset"
DOMAIN_DIR = "domains"
STATE_FILE = "update_state.json"


@dataclass(frozen=True)
class ListSource:
    """Один список: имя, тип и URL «сырого» файла на GitHub."""

    name: str
    kind: str          # "ipset" | "domain"
    url: str
    description: str = ""


LIST_SOURCES: tuple[ListSource, ...] = (
    ListSource(
        name="ru-bypass",
        kind="ipset",
        url=f"{_RAW}/V3nilla/IPSets-For-Bypass-in-Russia/master/ipset-all.txt",
        description="IP/CIDR обхода DPI в России",
    ),
    ListSource(
        name="telegram",
        kind="domain",
        url=f"{_RAW}/v2fly/domain-list-community/master/data/telegram",
        description="Домены Telegram",
    ),
    ListSource(
        name="rutracker",
        kind="domain",
        url=f"{_RAW}/v2fly/domain-list-community/master/data/rutracker",
        description="Зеркала RuTracker",
    ),
    ListSource(
        name="youtube",
        kind="domain",
        url=f"{_RAW}/v2fly/domain-list-community/master/data/youtube",
        description="Домены YouTube",
    ),
    ListSource(
        name="discord",
        kind="domain",
        url=f"{_RAW}/v2fly/domain-list-community/master/data/discord",
        description="Домены Discord",
    ),
)


@dataclass
class RouteLists:
    """Что нашлось на диске и что стоит подмешать в конфиги движков."""

    ipset_files: list[Path] = field(default_factory=list)
    domains: dict[str, Path] = field(default_factory=dict)

    def is_empty(self) -> bool:
        return not self.ipset_files and not self.domains


@dataclass
class UpdateReport:
    """Итог одного прогона апдейтера."""

    updated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    rolled_back: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failed

    def summary(self) -> str:
        parts = [f"обновлено: {len(self.updated)}"]
        if self.unchanged:
            parts.append(f"без изменений: {len(self.unchanged)}")
        if self.rolled_back:
            parts.append(f"откатано из .bak: {len(self.rolled_back)}")
        if self.failed:
            parts.append(f"ошибок: {len(self.failed)}")
        return "; ".join(parts)


# ----------------------------------------------------------------------
# Нормализация содержимого
# ----------------------------------------------------------------------
_CIDR_RE = re.compile(
    r"^(?:"
    r"(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?"          # IPv4 или IPv4/CIDR
    r"|"
    r"[0-9a-fA-F:]+(?:/\d{1,3})?"                     # IPv6 или IPv6/CIDR
    r")$"
)

_DOMAIN_PREFIXES = ("domain:", "full:", "keyword:", "domain_suffix:", "+.", "-.")

#: Строки v2fly-формата, которые не являются доменом и должны отбрасываться:
#: ``include:`` подключает другой список, ``regexp:`` — регулярное выражение,
#: остальные — директивы синтаксиса. В sing-box ``domain_suffix`` их
#: подставить нельзя, поэтому выбрасываем.
_DOMAIN_SKIP_PREFIXES = ("include:", "regexp:", "process:", "payload:", "user-rule:")


def normalize_ipset(text: str) -> list[str]:
    """Оставляет только валидные IP/CIDR, убирая комментарии и дубли."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//", ";", "!")):
            continue
        line = line.split("#", 1)[0].strip()
        if not line or not _CIDR_RE.match(line):
            continue
        if line in seen:
            continue
        seen.add(line)
        result.append(line)
    return result


def normalize_domains(text: str) -> list[str]:
    """Оставляет только домены, приводя v2fly-префиксы к «голым» именам.

    Директивы ``include:`` / ``regexp:`` / ``process:`` и прочее отбрасываются:
    это не домены, а инструкции для других движков, и в ``domain_suffix``
    sing-box их подставить нельзя.
    """
    result: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//", ";", "!", "@@")):
            continue
        if line.startswith(_DOMAIN_SKIP_PREFIXES):
            continue
        for prefix in _DOMAIN_PREFIXES:
            if line.startswith(prefix):
                line = line[len(prefix):]
                break
        line = line.strip().lower().rstrip(".")
        if not line or " " in line or "/" in line:
            continue
        if line in seen:
            continue
        seen.add(line)
        result.append(line)
    return result


# ----------------------------------------------------------------------
# Апдейтер
# ----------------------------------------------------------------------
class Updater:
    """Загружает списки в ``configs/lists/`` с бэкапами и откатом на ``.bak``."""

    def __init__(
        self,
        lists_dir: Path,
        settings_store: SettingsStore,
        on_message: Callable[[str], None] | None = None,
        sources: tuple[ListSource, ...] = LIST_SOURCES,
    ) -> None:
        self._lists_dir = Path(lists_dir)
        self._settings = settings_store
        self._on_message = on_message or (lambda text: None)
        self._sources = sources
        self._lock = threading.RLock()

    def set_message_callback(self, callback: Callable[[str], None] | None) -> None:
        """Позволяет привязать статус-бар уже после создания апдейтера."""
        self._on_message = callback or (lambda text: None)

    # ------------------------------------------------------------------
    # Пути
    # ------------------------------------------------------------------
    @property
    def lists_dir(self) -> Path:
        return self._lists_dir

    @property
    def state_path(self) -> Path:
        return self._lists_dir / STATE_FILE

    def target_path(self, source: ListSource) -> Path:
        folder = IPSET_DIR if source.kind == "ipset" else DOMAIN_DIR
        suffix = ".cidr" if source.kind == "ipset" else ".txt"
        return self._lists_dir / folder / f"{source.name}{suffix}"

    # ------------------------------------------------------------------
    # Состояние
    # ------------------------------------------------------------------
    def last_update(self) -> datetime | None:
        """Момент последнего успешного обновления (или None)."""
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            return None
        raw = str(data.get("last_update", ""))
        if not raw:
            return None
        try:
            moment = datetime.fromisoformat(raw)
        except ValueError:
            return None
        return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)

    def should_auto_update(self, now: datetime | None = None) -> bool:
        """Пора ли фоновой проверке: не чаще раза в 24 часа."""
        settings = self._settings.value
        if not settings.lists_auto_update:
            return False
        last = self.last_update()
        if last is None:
            return True
        now = now or datetime.now(timezone.utc)
        return (now - last) >= UPDATE_INTERVAL

    def _save_state(self, report: UpdateReport) -> None:
        if not report.updated and not report.unchanged:
            return
        payload = {"last_update": datetime.now(timezone.utc).isoformat()}
        tmp = self.state_path.with_suffix(".json.tmp")
        try:
            self._lists_dir.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self.state_path)
        except OSError as exc:
            log.error("Не удалось сохранить состояние апдейтера: %s", exc)
        finally:
            tmp.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # Загрузка
    # ------------------------------------------------------------------
    def _resolve_url(self, url: str) -> str:
        """Подставляет зеркало из настроек, если оно задано."""
        mirror = (self._settings.value.github_mirror or "").strip().rstrip("/")
        if not mirror:
            return url
        for prefix in (_RAW, "https://github.com/"):
            if url.startswith(prefix):
                return mirror + url[len(prefix):]
        return url

    def _client(self) -> httpx.Client:
        proxy = (self._settings.value.updater_proxy or "").strip()
        kwargs: dict = {"timeout": DOWNLOAD_TIMEOUT, "follow_redirects": True}
        if proxy:
            kwargs["proxy"] = proxy
        return httpx.Client(**kwargs)

    def _fetch(self, client: httpx.Client, source: ListSource) -> str:
        url = self._resolve_url(source.url)
        response = client.get(url)
        response.raise_for_status()
        return response.text

    def update_all(self, force: bool = False) -> UpdateReport:
        """Обновляет все списки. Никогда не бросает исключений наружу."""
        with self._lock:
            if not force and not self.should_auto_update():
                log.debug("Апдейтер баз: следующий запуск ещё не наступил")
                return UpdateReport()

            report = UpdateReport()
            try:
                self._lists_dir.mkdir(parents=True, exist_ok=True)
                with self._client() as client:
                    for source in self._sources:
                        self._update_one(client, source, report)
            except httpx.HTTPError as exc:
                message = f"Апдейтер баз IP: сеть недоступна ({exc.__class__.__name__})"
                log.warning(message)
                report.warnings.append(message)
                self._on_message(message)
            except OSError as exc:
                message = f"Апдейтер баз IP: ошибка диска ({exc})"
                log.error(message)
                report.warnings.append(message)
                self._on_message(message)

            self._save_state(report)
            if report.warnings:
                for warning in report.warnings:
                    self._on_message(warning)
            return report

    def _update_one(self, client: httpx.Client, source: ListSource, report: UpdateReport) -> None:
        target = self.target_path(source)
        backup = target.with_suffix(target.suffix + ".bak")
        normalizer = normalize_ipset if source.kind == "ipset" else normalize_domains

        try:
            text = self._fetch(client, source)
        except (httpx.HTTPError, OSError) as exc:
            self._rollback(target, backup, source, report, f"сеть: {exc.__class__.__name__}")
            return

        entries = normalizer(text)
        if len(entries) < MIN_ENTRIES:
            self._rollback(
                target, backup, source, report,
                f"получен пустой/некорректный список ({len(entries)} строк)",
            )
            return

        # Бэкап текущего файла — до любой перезаписи.
        if target.is_file():
            try:
                shutil.copy2(target, backup)
            except OSError as exc:
                log.warning("Не удалось сделать бэкап %s: %s", target.name, exc)

        payload = "\n".join(entries) + "\n"
        if target.is_file() and target.read_text(encoding="utf-8", errors="replace") == payload:
            report.unchanged.append(source.name)
            return

        tmp = target.with_suffix(target.suffix + ".tmp")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(payload, encoding="utf-8")
            tmp.replace(target)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            self._rollback(target, backup, source, report, f"диск: {exc}")
            return

        report.updated.append(source.name)
        log.info("База %r обновлена: %d записей", source.name, len(entries))

    def _rollback(
        self,
        target: Path,
        backup: Path,
        source: ListSource,
        report: UpdateReport,
        reason: str,
    ) -> None:
        """Восстанавливает ``.bak`` и пишет предупреждение (без краша)."""
        if backup.is_file():
            try:
                shutil.copy2(backup, target)
                report.rolled_back.append(source.name)
                message = f"База «{source.name}» повреждена при загрузке ({reason}) — восстановлена из .bak"
            except OSError as exc:
                message = f"База «{source.name}» не обновлена ({reason}) и не восстановлена: {exc}"
        else:
            message = f"База «{source.name}» не обновлена ({reason}), локальной копии нет"
        log.warning(message)
        report.failed.append(source.name)
        report.warnings.append(message)

    # ------------------------------------------------------------------
    # Что лежит на диске
    # ------------------------------------------------------------------
    def route_lists(self) -> RouteLists:
        """Сканирует ``configs/lists/`` и отдаёт пути для конфигов движков."""
        result = RouteLists()
        ipset_dir = self._lists_dir / IPSET_DIR
        if ipset_dir.is_dir():
            result.ipset_files = sorted(
                path for path in ipset_dir.glob("*.cidr")
                if path.stat().st_size > 0 and not path.name.endswith(".bak")
            )
        domain_dir = self._lists_dir / DOMAIN_DIR
        if domain_dir.is_dir():
            for path in sorted(domain_dir.glob("*.txt")):
                if path.stat().st_size == 0:
                    continue
                result.domains[path.stem] = path
        return result

    def ipset_args(self) -> list[str]:
        """Аргументы ``--ipset=<файл>`` для winws.exe."""
        return [f"--ipset={path}" for path in self.route_lists().ipset_files]


# ----------------------------------------------------------------------
# Этап 4Б-1: база сервисов v2fly (v2fly/domain-list-community)
# ----------------------------------------------------------------------

#: GitHub API: полное дерево репозитория v2fly/domain-list-community.
V2FLY_TREE_URL = (
    "https://api.github.com/repos/v2fly/domain-list-community"
    "/git/trees/master?recursive=1"
)

#: База «сырых» файлов с доменами отдельных сервисов.
V2FLY_RAW_BASE = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data"


def _app_base_dir() -> Path:
    """Корень проекта, frozen-совместимо (та же логика, что в ``main.py``)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


#: Кэш индекса сервисов: список имён в ``configs/v2fly_index.json``.
V2FLY_INDEX_FILE = _app_base_dir() / "configs" / "v2fly_index.json"

#: Максимальная глубина раскрытия директив ``include:`` (3 уровня).
V2FLY_MAX_INCLUDE_DEPTH = 3

#: Встроенный стартовый список популярных сервисов — работает без сети.
POPULAR_V2FLY_SERVICES: tuple[str, ...] = (
    "google-gemini",
    "openai",
    "anthropic",
    "perplexity",
    "youtube",
    "twitch",
    "steam",
    "epicgames",
    "riot",
    "ubisoft",
    "blizzard",
    "discord",
    "telegram",
    "rutracker",
    "instagram",
    "twitter",
    "spotify",
    "netflix",
    "github",
    "cursor",
)

#: Популярные алиасы: то, что вводит пользователь, -> имя в базе v2fly.
V2FLY_ALIASES: dict[str, str] = {
    "gemini": "google-gemini",
    "chatgpt": "openai",
    "claude": "anthropic",
    "insta": "instagram",
    "x": "twitter",
}


def _v2fly_client(proxy_url: str | None) -> httpx.Client:
    """httpx-клиент с опциональным прокси для запросов к v2fly."""
    kwargs: dict = {"timeout": DOWNLOAD_TIMEOUT, "follow_redirects": True}
    proxy = (proxy_url or "").strip()
    if proxy:
        kwargs["proxy"] = proxy
    return httpx.Client(**kwargs)


def resolve_v2fly_service_name(service_name: str) -> str:
    """Применяет словарь алиасов: ``chatgpt`` -> ``openai``, ``x`` -> ``twitter``."""
    name = (service_name or "").strip().lower()
    return V2FLY_ALIASES.get(name, name)


def read_v2fly_index_cache() -> list[str]:
    """Читает кэш индекса из ``configs/v2fly_index.json`` ([] если нет/повреждён)."""
    try:
        data = json.loads(V2FLY_INDEX_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [str(item).strip() for item in data if isinstance(item, str) and str(item).strip()]


def _write_v2fly_index_cache(names: list[str]) -> None:
    """Сохраняет кэш индекса; ошибки диска не прерывают работу."""
    try:
        V2FLY_INDEX_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = V2FLY_INDEX_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(names, ensure_ascii=False), encoding="utf-8")
        tmp.replace(V2FLY_INDEX_FILE)
    except OSError as exc:
        log.warning("Не удалось сохранить кэш индекса v2fly: %s", exc)


def fetch_v2fly_index(proxy_url: str | None = None) -> list[str]:
    """Загружает список имён сервисов из v2fly/domain-list-community.

    Извлекает имена из путей ``data/<name>`` в дереве репозитория,
    объединяет с :data:`POPULAR_V2FLY_SERVICES` и кэширует результат в
    ``configs/v2fly_index.json``. При ошибке сети возвращает локальный кэш
    или встроенный список популярных сервисов. Исключений не бросает.
    """
    try:
        with _v2fly_client(proxy_url) as client:
            response = client.get(V2FLY_TREE_URL)
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, OSError, ValueError) as exc:
        log.warning(
            "Индекс v2fly: сеть недоступна (%s) — использую кэш", exc.__class__.__name__
        )
        return read_v2fly_index_cache() or list(POPULAR_V2FLY_SERVICES)

    names: set[str] = set()
    tree = payload.get("tree") if isinstance(payload, dict) else None
    if isinstance(tree, list):
        for entry in tree:
            if not isinstance(entry, dict):
                continue
            path = str(entry.get("path", ""))
            if not path.startswith("data/"):
                continue
            name = path[len("data/"):].strip()
            if name and "/" not in name:
                names.add(name)
    names.update(POPULAR_V2FLY_SERVICES)
    result = sorted(names)
    _write_v2fly_index_cache(result)
    return result


def fetch_v2fly_service_domains(
    service_name: str,
    proxy_url: str | None = None,
    _visited: set[str] | None = None,
) -> list[str]:
    """Домены сервиса v2fly с рекурсивным раскрытием ``include:``.

    * применяет алиасы (:data:`V2FLY_ALIASES`);
    * рекурсивно раскрывает ``include:<другой_сервис>`` с защитой от циклов
      через ``_visited`` и ограничением глубины
      :data:`V2FLY_MAX_INCLUDE_DEPTH` уровней;
    * очищает домены от комментариев ``#...``, префиксов ``full:``/``domain:``
      и тегов ``@ads``/``@cn``, отбрасывает ``regexp:``/``keyword:`` и
      исключающие правила v2fly (строки с ведущим ``-``);
    * возвращает уникальный отсортированный список чистых доменов.
      При ошибке сети возвращает уже собранное (возможно, пустое).

    На весь рекурсивный обход используется один экземпляр ``httpx.Client``.
    """
    name = resolve_v2fly_service_name(service_name)
    if not name:
        return []
    visited: set[str] = set() if _visited is None else _visited
    with _v2fly_client(proxy_url) as client:
        return sorted(set(_fetch_v2fly_domains(name, client, visited, depth=0)))


def _fetch_v2fly_domains(
    service_name: str,
    client: httpx.Client,
    visited: set[str],
    depth: int,
) -> list[str]:
    """Рекурсивная загрузка одного файла сервиса с раскрытием ``include:``."""
    if service_name in visited or depth > V2FLY_MAX_INCLUDE_DEPTH:
        return []
    visited.add(service_name)

    url = f"{V2FLY_RAW_BASE}/{service_name}"
    try:
        response = client.get(url)
        response.raise_for_status()
        text = response.text
    except (httpx.HTTPError, OSError) as exc:
        log.warning(
            "Сервис v2fly %r не загружен (%s)", service_name, exc.__class__.__name__
        )
        return []

    domains: list[str] = []
    includes: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split("#", 1)[0].strip()  # встроенный комментарий
        if not line:
            continue
        # Исключающее правило v2fly (-ads.example.com, -domain:ads.example.com):
        # отбрасываем сразу, чтобы исключение не превратилось во включение.
        if line.startswith("-"):
            continue
        if line.startswith("include:"):
            included = resolve_v2fly_service_name(line[len("include:"):].strip())
            if included:
                includes.append(included)
            continue
        if line.startswith(("regexp:", "keyword:", "process:", "payload:", "user-rule:")):
            continue
        for prefix in ("full:", "domain:", "domain_suffix:"):
            if line.startswith(prefix):
                line = line[len(prefix):]
                break
        # Отбрасываем теги (@ads, @cn и т.п.), домен — первый оставшийся токен.
        domain = ""
        for token in line.split():
            if token.startswith("@"):
                continue
            if not domain:
                domain = token
        domain = domain.lower().lstrip("+.").rstrip(".")
        if not domain or domain.startswith("-") or " " in domain or "/" in domain or "@" in domain:
            continue
        domains.append(domain)

    # Раскрытие include:: защита от циклов через visited, лимит глубины.
    if depth < V2FLY_MAX_INCLUDE_DEPTH:
        for included in includes:
            domains.extend(_fetch_v2fly_domains(included, client, visited, depth + 1))

    return domains