"""Модель и хранилище профилей приложений (configs/profiles.json)."""

from __future__ import annotations

import json
import logging
import re
import threading
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

log = logging.getLogger("netorchestrator.profiles")

#: Доступные движки обхода.
ENGINE_ZAPRET = "zapret"
ENGINE_BYEDPI = "byedpi"
ENGINE_SINGBOX = "singbox"
ENGINES: tuple[str, ...] = (ENGINE_ZAPRET, ENGINE_BYEDPI, ENGINE_SINGBOX)

#: Базовая стратегия zapret, применяемая к профилю «по умолчанию».
DEFAULT_STRATEGY: tuple[str, ...] = (
    "--dpi-desync=fake,split2",
    "--dpi-desync-ttl=2",
    "--dpi-desync-repeats=8",
    "--dpi-desync-fooling=md5sig",
)

#: Проверенные пресеты для Шага 2 каскадной калибровки — рабочие комбинации
#: из актуальных сборок zapret-discord-youtube (фильтры РФ).
#: Примечание: ``--dpi-desync-split-seqovl-pattern=<файл>`` в пресете
#: ``multisplit-seqovl-quic`` отбрасывается в ``ProcessManager.build_command``,
#: если соответствующий .bin отсутствует в bin/ (иначе winws.exe упадёт).
ZAPRET_PRESETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "fake-fakedsplit-tls",
        (
            "--dpi-desync=fake,fakedsplit",
            "--dpi-desync-split-pos=1",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
            "--dpi-desync-repeats=6",
        ),
    ),
    (
        "fake-multisplit-badseq",
        (
            "--dpi-desync=fake,multisplit",
            "--dpi-desync-split-pos=1,midsld",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-repeats=6",
        ),
    ),
    (
        "fake-split2-autottl",
        (
            "--dpi-desync=fake,split2",
            "--dpi-desync-split-seqovl=1",
            "--dpi-desync-split-pos=2",
            "--dpi-desync-fooling=md5sig",
            "--dpi-desync-autottl=2",
        ),
    ),
    (
        "multisplit-seqovl-quic",
        (
            "--dpi-desync=multisplit",
            "--dpi-desync-split-pos=1,midsld",
            "--dpi-desync-split-seqovl=2",
            "--dpi-desync-split-seqovl-pattern=quic_initial_www_google_com.bin",
        ),
    ),
    (
        "fake-disorder2-badseq",
        (
            "--dpi-desync=fake,disorder2",
            "--dpi-desync-autottl=2",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-repeats=8",
        ),
    ),
    (
        "split2-autottl",
        (
            "--dpi-desync=split2",
            "--dpi-desync-split-pos=1",
            "--dpi-desync-autottl=2",
        ),
    ),
)
#: Пресеты ByeDPI в **реальном** синтаксиса аргументов ``ciadpi.exe``
#: (сверено с ``ciadpi.exe --help``: ``-s`` там означает ``--split``,
#: а не «socks-сервер», поэтому флагов ``--dpi-desync`` быть не должно).
#: Первый пресет ``byedpi-youtube-mobile`` — проверенная живьём
#: компактная комбинация (слитная запись ``-o1 -s1 -r1+s -r-5+se``:
#: oob=1, split=1, tlsrec=1+s, tlsrec=-5+se), бинарник принимает её
#: без ошибок запуска.
BYEDPI_PRESETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("byedpi-youtube-mobile", ("-o1", "-s1", "-r1+s", "-r-5+se")),
    ("byedpi-oob", ("--oob", "1")),
    ("byedpi-split", ("--split", "1")),
    ("byedpi-disorder", ("--disorder", "1")),
    ("byedpi-fake-ttl", ("--fake", "1", "--ttl", "1")),
    ("byedpi-tlsrec", ("--tlsrec", "1")),
)

#: Базовые аргументы ciadpi.exe: локальный SOCKS5-сервер на 127.0.0.1.
#: Флаг ``-s`` здесь быть не может — это ``--split``, а не адрес апстрима.
BYEDPI_BASE_ARGS: tuple[str, ...] = ("-i", "127.0.0.1")

#: URL, которыми проверяется работоспособность профиля.
DEFAULT_CHECK_URLS: dict[str, str] = {
    "youtube": "https://www.youtube.com/generate_204",
    "браузер": "https://www.youtube.com/generate_204",
    "rutracker": "https://rutracker.org",
    "telegram": "https://api.telegram.org",
    "discord": "https://discord.com/api/v9/gateway",
    "alecaframe": "https://alecaframe.com",
    "warframe": "https://warframe.com",
    "little genius": "https://soulframe.com",
    "soulframe": "https://soulframe.com",
}
FALLBACK_CHECK_URL = "https://www.microsoft.com"


def default_check_url(name: str) -> str:
    lowered = name.lower()
    for key, url in DEFAULT_CHECK_URLS.items():
        if key in lowered:
            return url
    return FALLBACK_CHECK_URL


@dataclass
class Profile:
    """Одно «приложение» в интерфейсе: процессы, домены и способ обхода."""

    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    name: str = ""
    processes: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    enabled: bool = False
    active_engine: str = ENGINE_ZAPRET
    strategy_args: list[str] = field(default_factory=lambda: list(DEFAULT_STRATEGY))
    check_url: str = FALLBACK_CHECK_URL
    local_port: int | None = None
    #: Найденный рабочий бесплатный сервер (vless://, ss://, socks5://),
    #: сохранённый Шагом 3 автопула, когда глобальный settings.fallback_url пуст.
    fallback_url: str = ""
    #: Гибридный режим: TCP/HTTPS через ByeDPI + UDP/QUIC через Zapret.
    hybrid_mode: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Profile":
        engine = str(data.get("active_engine", ENGINE_ZAPRET)).lower()
        if engine not in ENGINES:
            engine = ENGINE_ZAPRET
        strategy = data.get("strategy_args") or list(DEFAULT_STRATEGY)
        port = data.get("local_port")
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:12]),
            name=str(data.get("name", "")).strip(),
            processes=[str(p).strip() for p in data.get("processes", []) if str(p).strip()],
            domains=[str(d).strip().lower() for d in data.get("domains", []) if str(d).strip()],
            enabled=bool(data.get("enabled", False)),
            active_engine=engine,
            strategy_args=[str(a) for a in strategy],
            check_url=str(data.get("check_url") or FALLBACK_CHECK_URL),
            local_port=int(port) if isinstance(port, int) else None,
            fallback_url=str(data.get("fallback_url") or "").strip(),
            hybrid_mode=bool(data.get("hybrid_mode", False)),
        )

    @property
    def slug(self) -> str:
        """Безопасное имя для файла hostlist."""
        base = re.sub(r"[^0-9A-Za-z._-]+", "_", self.name).strip("._") or self.id
        return base[:48]

    @property
    def hostlist_stem(self) -> str:
        """Уникальное имя hostlist: слаг + короткий ID профиля (без коллизий)."""
        return f"{self.slug}_{self.id[:6]}"


#: Домены десктопного Discord, которые обязаны идти через обход.
#: ``discordapp.com`` добавлен отдельно: старый домен всё ещё встречается
#: в сертификатах и SNI клиента, а ``domain_suffix`` в sing-box не
#: покрывает «родственную» зону автоматически.
DISCORD_DOMAINS: tuple[str, ...] = (
    "discord.com", "discordapp.com", "discordapp.net", "discord.gg",
    "discord.media", "discordcdn.com", "discord.co", "discord.gift",
    "discord.gifts", "discord.new", "discord.store", "discord.dev",
    "discordstatus.com", "dis.gd", "discordactivities.com", "discordsays.com",
)

#: Боевая стратегия zapret для Discord по умолчанию: ``fake,fakedsplit``
#: с badseq-футлингом и google-клиентхелло — проверенная комбинация из
#: сборок zapret-discord-youtube, стабильно проходящая DPI на
#: ``gateway.discord.gg`` (WebSocket) без залипания «Ожидание подключения».
DISCORD_STRATEGY: tuple[str, ...] = (
    "--dpi-desync=fake,fakedsplit",
    "--dpi-desync-split-pos=1",
    "--dpi-desync-fooling=badseq",
    "--dpi-desync-fake-tls=tls_clienthello_www_google_com.bin",
    "--dpi-desync-repeats=6",
)

#: Домены YouTube: основной сайт, короткие ссылки, видео-CDN (googlevideo),
#: картинки (ytimg/ggpht/googleusercontent), Google-сервисы (auth, Play,
#: API, l.google — стриминговые эндпоинты).
YOUTUBE_DOMAINS: tuple[str, ...] = (
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "ggpht.com", "l.google.com", "play.google.com",
    "googleusercontent.com", "googleapis.com",
)

#: Проверенная стратегия ByeDPI для YouTube (слитная компактная запись,
#: бинарник ciadpi.exe принимает: oob=1, split=1, tlsrec=1+s, tlsrec=-5+se).
YOUTUBE_STRATEGY: tuple[str, ...] = ("-o1", "-s1", "-r1+s", "-r-5+se")


#: Домены AlecaFrame: сайт и API (включая новое зерло ``api.alecaframe.io``),
#: CDN Warframe/Overwolf и CloudFront — статика клиента раздаётся именно
#: через ``*.cloudfront.net``, без неё оверлей не грузит данные.
ALECAFRAME_DOMAINS: tuple[str, ...] = (
    "alecaframe.com", "cdn.alecaframe.com", "api.alecaframe.com",
    "api.alecaframe.io",
    "stats.alecaframe.com", "assets.alecaframe.com", "static.alecaframe.com",
    "images.alecaframe.com", "media.alecaframe.com",
    "warframe.market", "api.warframe.market",
    "overwolf.com", "cdn.overwolf.com", "content.overwolf.com",
    "warframe.com", "content.warframe.com", "static.wikia.nocookie.net",
    "cloudfront.net",
)

#: Домены Little Genius: карта/вики avakot.org, Soulframe и CloudFront
#: (обновления и статика раздаются через ``*.cloudfront.net``).
LITTLE_GENIUS_DOMAINS: tuple[str, ...] = (
    "lg.avakot.org",
    "avakot.org",
    "soulmap.avakot.org",
    "wiki.avakot.org",
    "cdn.avakot.org",
    "api.avakot.org",
    "assets.avakot.org",
    "soulframe.com",
    "content.soulframe.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "cloudfront.net",
)


#: Ключевые домены Telegram: профиль обязан содержать все они, чтобы
#: проверка Шага 3 шла по всем доменам, а не по одному.
TELEGRAM_DOMAINS: tuple[str, ...] = (
    "telegram.org",
    "api.telegram.org",
    "web.telegram.org",
    "t.me",
    "desktop.telegram.org",
    "tdesktop.com",
    "telegram.me",
)


def default_profiles() -> list[Profile]:
    """Предустановленные профили, создаваемые при первом запуске."""
    seeds = [
        ("YouTube / Браузер", [], list(YOUTUBE_DOMAINS)),
        ("RuTracker", [], ["rutracker.org", "rutracker.net"]),
        ("Telegram", ["Telegram.exe"], list(TELEGRAM_DOMAINS)),
        ("Discord", ["Discord.exe"], list(DISCORD_DOMAINS)),
        ("AlecaFrame", ["Warframe.x64.exe", "AlecaFrame.exe"], list(ALECAFRAME_DOMAINS)),
        ("Little Genius", ["Little Genius.exe", "LittleGenius.exe"], list(LITTLE_GENIUS_DOMAINS)),
    ]
    profiles = []
    for name, processes, domains in seeds:
        profile = Profile(name=name, processes=processes, domains=domains)
        profile.check_url = default_check_url(name)
        if name == "Discord":
            # Боевая zapret-стратегия fake,fakedsplit (см. DISCORD_STRATEGY)
            # проходит DPI на gateway.discord.gg стабильно.
            profile.active_engine = ENGINE_ZAPRET
            profile.strategy_args = list(DISCORD_STRATEGY)
            profile.hybrid_mode = False
        elif name in ("AlecaFrame", "Little Genius"):
            # Боевой Zapret для игровых лаунчеров: та же проверенная
            # стратегия fake,fakedsplit, что и для Discord — она стабильно
            # проходит DPI на TLS-рукопожатиях API и CloudFront-раздаче.
            profile.active_engine = ENGINE_ZAPRET
            profile.hybrid_mode = False
            profile.strategy_args = list(DISCORD_STRATEGY)
        elif name.startswith("YouTube"):
            # Проверенная стратегия YouTube: ByeDPI с компактной комбинацией
            # -o1 -s1 -r1+s -r-5+se (см. BYEDPI_PRESETS[0]).
            profile.active_engine = ENGINE_BYEDPI
            profile.strategy_args = list(YOUTUBE_STRATEGY)
        elif name == "Telegram":
            # Telegram обходится СТРОГО через sing-box (туннель): DPI-движки
            # (Zapret/ByeDPI) не снимают блокировку MTProto/TLS, а гибрид
            # только ломает маршрутизацию. Стратегия не нужна — движок
            # туннелирует весь трафик профиля через выбранный узел.
            profile.active_engine = ENGINE_SINGBOX
            profile.hybrid_mode = False
            profile.strategy_args = []
        profiles.append(profile)
    return profiles


class ProfileStore:
    """Загрузка/сохранение профилей с защитой от гонок."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._lock = threading.RLock()
        self._profiles: list[Profile] = []

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> list[Profile]:
        with self._lock:
            if self._path.exists():
                try:
                    raw = json.loads(self._path.read_text(encoding="utf-8"))
                    self._profiles = [Profile.from_dict(item) for item in raw.get("profiles", [])]
                except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
                    log.error("Файл профилей повреждён (%s), создаю набор по умолчанию", exc)
                    self._profiles = default_profiles()
                    self._save_locked()
            else:
                log.info("Профилей нет — создаю предустановленный набор")
                self._profiles = default_profiles()
                self._save_locked()
            self._sync_discord_defaults()
            self._sync_alecaframe_defaults()
            self._sync_little_genius_defaults()
            self._sync_telegram_defaults()
            return list(self._profiles)

    def _sync_telegram_defaults(self) -> None:
        """Мягкая синхронизация ключевых доменов и движка Telegram.

        Существующий ``profiles.json`` на диске мог сохранить старый
        укороченный список доменов Telegram — дополняем его всеми
        ключевыми доменами из :data:`TELEGRAM_DOMAINS`, чтобы проверка
        Шага 3 шла по всем доменам Telegram, а не по одному.

        Миграция движка: Telegram обходится СТРОГО через sing-box. Если
        сохранённый профиль сидит на DPI-движке (zapret/byedpi) или в
        гибридном режиме — переводим его на ``active_engine="singbox"``,
        ``hybrid_mode=False`` и пустую стратегию, иначе трафик Telegram
        уходит мимо туннеля и не открывается.
        """
        telegram_profile = next(
            (p for p in self._profiles if p.id == "telegram" or p.name.strip().lower() == "telegram"),
            None,
        )
        if telegram_profile is None:
            return

        changed = False
        default_domains = set(TELEGRAM_DOMAINS)
        current_domains = {d.lower() for d in telegram_profile.domains}

        missing = default_domains - current_domains
        if missing:
            telegram_profile.domains = list(telegram_profile.domains) + sorted(missing)
            changed = True

        # Миграция: Telegram только на sing-box, без гибрида и DPI-стратегий.
        if (
            telegram_profile.active_engine != ENGINE_SINGBOX
            or telegram_profile.hybrid_mode
            or telegram_profile.strategy_args
        ):
            telegram_profile.active_engine = ENGINE_SINGBOX
            telegram_profile.hybrid_mode = False
            telegram_profile.strategy_args = []
            changed = True

        if changed:
            log.info("Профиль Telegram: синхронизированы домены и режим sing-box")
            self._save_locked()

    def _sync_discord_defaults(self) -> None:
        """Мягкая синхронизация дефолтных доменов и стратегии для встроенного профиля Discord.

        Если в загруженном configs/profiles.json у профиля id == "discord" меньше доменов,
        чем в DISCORD_DOMAINS, дополняем его недостающими. Если у профиля стоит старая
        byedpi-стратегия (["--oob", "1"] или ["--oob", "1", "--split", "1", "--disorder", "1"]),
        переводим его на zapret с боевой DISCORD_STRATEGY (active_engine="zapret",
        hybrid_mode=False). Сохраняем файл, если были изменения.
        """
        discord_profile = next((p for p in self._profiles if p.id == "discord"), None)
        if discord_profile is None:
            return

        changed = False
        default_domains = set(DISCORD_DOMAINS)
        current_domains = set(discord_profile.domains)

        # Дополняем недостающие домены.
        missing = default_domains - current_domains
        if missing:
            discord_profile.domains = list(discord_profile.domains) + list(missing)
            changed = True

        # Миграция со старой byedpi-стратегии на zapret fake,fakedsplit.
        old_strategies = (
            ["--oob", "1"],
            ["--oob", "1", "--split", "1", "--disorder", "1"],
        )
        if discord_profile.strategy_args in old_strategies:
            discord_profile.active_engine = ENGINE_ZAPRET
            discord_profile.strategy_args = list(DISCORD_STRATEGY)
            discord_profile.hybrid_mode = False
            changed = True

        if changed:
            log.info("Профиль Discord: синхронизированы дефолтные домены и стратегия")
            self._save_locked()

    def _sync_alecaframe_defaults(self) -> None:
        """Мягкая синхронизация доменов и боевого Zapret для AlecaFrame.

        Если в загруженном configs/profiles.json у профиля id == "alecaframe"
        не хватает доменов из ALECAFRAME_DOMAINS (включая ``api.alecaframe.io``
        и ``cloudfront.net``) — дополняем их. Если профиль всё ещё сидит на
        ``active_engine == "byedpi"`` — переводим на zapret с боевой
        DISCORD_STRATEGY (``hybrid_mode=False``). Файл сохраняем при изменениях.
        """
        alecaframe_profile = next((p for p in self._profiles if p.id == "alecaframe"), None)
        if alecaframe_profile is None:
            return

        changed = False
        default_domains = set(ALECAFRAME_DOMAINS)
        current_domains = set(alecaframe_profile.domains)

        missing = default_domains - current_domains
        if missing:
            alecaframe_profile.domains = list(alecaframe_profile.domains) + list(missing)
            changed = True

        if alecaframe_profile.active_engine == ENGINE_BYEDPI:
            alecaframe_profile.active_engine = ENGINE_ZAPRET
            alecaframe_profile.hybrid_mode = False
            alecaframe_profile.strategy_args = list(DISCORD_STRATEGY)
            changed = True

        if changed:
            log.info("Профиль AlecaFrame: синхронизированы CDN-домены и боевой Zapret")
            self._save_locked()

    def _sync_little_genius_defaults(self) -> None:
        """Мягкая синхронизация доменов и боевого Zapret для Little Genius.

        Если в загруженном configs/profiles.json у профиля id == "little_genius"
        пустой список доменов или не хватает доменов из LITTLE_GENIUS_DOMAINS
        (включая ``cloudfront.net``) — дополняем их. Если профиль всё ещё сидит
        на ``active_engine == "byedpi"`` — переводим на zapret с боевой
        DISCORD_STRATEGY (``hybrid_mode=False``). Файл сохраняем при изменениях.
        """
        little_genius_profile = next((p for p in self._profiles if p.id == "little_genius"), None)
        if little_genius_profile is None:
            return

        changed = False
        default_domains = set(LITTLE_GENIUS_DOMAINS)
        current_domains = set(little_genius_profile.domains)

        missing = default_domains - current_domains
        if missing:
            little_genius_profile.domains = list(little_genius_profile.domains) + list(missing)
            changed = True

        if little_genius_profile.active_engine == ENGINE_BYEDPI:
            little_genius_profile.active_engine = ENGINE_ZAPRET
            little_genius_profile.hybrid_mode = False
            little_genius_profile.strategy_args = list(DISCORD_STRATEGY)
            changed = True

        if changed:
            log.info("Профиль Little Genius: синхронизированы домены avakot/soulmap/wiki и Zapret")
            self._save_locked()

    def all(self) -> list[Profile]:
        with self._lock:
            return list(self._profiles)

    def active(self) -> list[Profile]:
        with self._lock:
            return [p for p in self._profiles if p.enabled]

    def get(self, profile_id: str) -> Profile | None:
        with self._lock:
            return next((p for p in self._profiles if p.id == profile_id), None)

    def add(self, name: str, processes: list[str], domains: list[str]) -> Profile:
        profile = Profile(name=name.strip(), processes=processes, domains=domains)
        profile.check_url = default_check_url(name)
        with self._lock:
            self._profiles.append(profile)
            self._save_locked()
        return profile

    def remove(self, profile_id: str) -> bool:
        with self._lock:
            before = len(self._profiles)
            self._profiles = [p for p in self._profiles if p.id != profile_id]
            changed = len(self._profiles) != before
            if changed:
                self._save_locked()
            return changed

    def set_enabled(self, profile_id: str, enabled: bool) -> Profile | None:
        with self._lock:
            profile = self.get(profile_id)
            if profile is None:
                return None
            profile.enabled = enabled
            self._save_locked()
            return profile

    def update(
        self,
        profile_id: str,
        *,
        name: str | None = None,
        processes: list[str] | None = None,
        domains: list[str] | None = None,
        active_engine: str | None = None,
        strategy_args: list[str] | None = None,
        local_port: int | None = None,
        check_url: str | None = None,
        fallback_url: str | None = None,
        hybrid_mode: bool | None = None,
    ) -> Profile | None:
        """Сохраняет правки профиля: результат калибровки или диалога «Настроить».

        ``None`` означает «поле не меняем» — так вызов из калибратора
        (только движок/стратегия) не затирает название и привязки.
        """
        with self._lock:
            profile = self.get(profile_id)
            if profile is None:
                return None
            if name is not None and name.strip():
                profile.name = name.strip()
            if processes is not None:
                profile.processes = [str(p).strip() for p in processes if str(p).strip()]
            if domains is not None:
                profile.domains = [
                    str(d).strip().lower() for d in domains if str(d).strip()
                ]
            if active_engine is not None and active_engine in ENGINES:
                profile.active_engine = active_engine
            if strategy_args is not None:
                profile.strategy_args = list(strategy_args)
            if local_port is not None:
                profile.local_port = local_port
            if check_url:
                profile.check_url = check_url
            if fallback_url is not None:
                profile.fallback_url = fallback_url.strip()
            if hybrid_mode is not None:
                profile.hybrid_mode = hybrid_mode
            self._save_locked()
            return profile

    def replace_all(self, profiles: list[Profile]) -> list[Profile]:
        """Полностью заменяет набор профилей (используется импортом настроек)."""
        with self._lock:
            self._profiles = list(profiles)
            self._save_locked()
            return list(self._profiles)

    def _save_locked(self) -> None:
        payload = {"profiles": [p.to_dict() for p in self._profiles]}
        tmp = self._path.with_suffix(".json.tmp")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(self._path)
        except OSError as exc:
            log.error("Не удалось сохранить профили: %s", exc)
        finally:
            tmp.unlink(missing_ok=True)
