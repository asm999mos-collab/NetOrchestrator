"""Управление тремя движками обхода: zapret, ByeDPI и sing-box.

* ``zapret`` (``bin/winws.exe``) — все активные zapret-профили склеиваются в
  **один** процесс: WinDivert может быть захвачен только раз, поэтому каждый
  профиль идёт отдельным блоком ``--hostlist=... <стратегия> --new``.
* ``byedpi`` (``bin/ciadpi.exe``) — на каждый активный профиль свой скрытый
  процесс с собственным локальным SOCKS5-портом (10810+).
* ``sing-box`` (``bin/sing-box.exe``) — один процесс с конфигом
  ``configs/sing-box.json``: mixed-inbound 127.0.0.1:10808 для скриптов
  пользователя и маршрутизация доменов профилей.
"""

from __future__ import annotations

import logging
import socket
import subprocess
import threading
import time
from pathlib import Path

import psutil

from .profiles import BYEDPI_BASE_ARGS, ENGINE_BYEDPI, ENGINE_SINGBOX, ENGINE_ZAPRET, Profile
from .settings import Settings, SettingsStore
from .singbox import allocate_port, build_config, is_port_free, write_config

log = logging.getLogger("netorchestrator.process_manager")

CREATE_NO_WINDOW = 0x08000000  # subprocess.CREATE_NO_WINDOW (Windows-only)

#: Файлы, без которых движок не запустится. WinDivert (DLL + драйвер)
#: нужен winws.exe, даже если сам winws.exe на месте.
ENGINE_REQUIRED_FILES: dict[str, tuple[str, ...]] = {
    ENGINE_ZAPRET: ("winws.exe", "WinDivert.dll", "WinDivert64.sys"),
    ENGINE_BYEDPI: ("ciadpi.exe",),
    ENGINE_SINGBOX: ("sing-box.exe",),
}

#: Глобальные аргументы zapret (перечисление портов), общие для всех блоков.
#: TCP 2053/2083/2087/2096/8443 — нестандартные порты голосовых медиа-серверов
#: Discord (discord.media): TLS-медиа-соединения Calls идут через них.
#: UDP 19294-19344,50000-50100 — STUN/RTC голосового Discord.
GLOBAL_ARGS: tuple[str, ...] = (
    "--wf-tcp=80,443,2053,2083,2087,2096,8443",
    "--wf-udp=443,19294-19344,50000-50100",
)

#: Ключевые слова браузерных профилей (Этап 4А-2: подавление QUIC).
BROWSER_KEYWORDS: tuple[str, ...] = ("youtube", "rutracker", "discord")

#: QUIC fake-файл для ``--dpi-desync-fake-quic`` (из архива bol-van/zapret).
#: Блок QUIC включается только если этот файл реально лежит в bin/:
#: иначе winws.exe падает при его отсутствии.
QUIC_FAKE_FILE = "quic_initial_www_google_com.bin"

#: Десинхронизация QUIC-блока (после --filter-udp=443 и --hostlist).
QUIC_BLOCK_ARGS: tuple[str, ...] = (
    "--dpi-desync=fake",
    "--dpi-desync-repeats=6",
    f"--dpi-desync-fake-quic={QUIC_FAKE_FILE}",
)

#: Блок голосового/медиа Discord (проверенный локальный .bat):
#: UDP STUN/RTC 19294-19344,50000-50100 с десинхронизацией fake по
#: discord/stun-файлам, затем TCP-блок для discord.media на нестандартных
#: портах 2053,2083,2087,2096,8443 (fake,hostfakesplit + подмена SNI).
#: Блок добавляется один раз, если среди активных профилей есть Discord
#: (процесс Discord.exe либо discord в имени/доменах).
DISCORD_VOICE_UDP_ARGS: tuple[str, ...] = (
    "--filter-udp=19294-19344,50000-50100",
    "--filter-l7=discord,stun",
    "--dpi-desync=fake",
    "--dpi-desync-fake-discord=quic_initial_www_google_com.bin",
    "--dpi-desync-fake-stun=quic_initial_www_google_com.bin",
    "--dpi-desync-repeats=6",
    "--new",
    "--filter-tcp=2053,2083,2087,2096,8443",
    "--hostlist-domains=discord.media",
    "--dpi-desync=fake,hostfakesplit",
    "--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com",
    "--dpi-desync-hostfakesplit-mod=host=www.google.com,altorder=1",
    "--dpi-desync-fooling=ts",
)


#: IP-подсети дата-центров Telegram (MTProto). Telegram.exe подключается
#: по бинарному протоколу MTProto напрямую по IP без TLS SNI, поэтому
#: --hostlist его не перехватывает — нужен --ipset по CIDR.
TELEGRAM_DC_CIDRS: tuple[str, ...] = (
    "149.154.160.0/20",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/22",
    "91.108.20.0/22",
    "91.108.56.0/22",
    "185.76.151.0/24",
    "95.161.64.0/20",
)

#: Блок MTProto для winws.exe при активном Telegram-профиле.
#: --ipset=<путь> подставляется в build_command.
TELEGRAM_MTPROTO_ARGS: tuple[str, ...] = (
    "--filter-tcp=80,443,5222",
    "--dpi-desync=fake,multisplit",
    "--dpi-desync-any-protocol=1",
    "--dpi-desync-cutoff=d3",
    "--dpi-desync-repeats=6",
    "--new",
)


def is_telegram_profile(profile: Profile) -> bool:
    """Профиль относится к Telegram: telegram.exe в processes (без учёта
    регистра) либо telegram в name/domains."""
    if any("telegram.exe" in proc.lower() for proc in profile.processes):
        return True
    haystack = " ".join([profile.name, *profile.domains]).lower()
    return "telegram" in haystack


def is_discord_profile(profile: Profile) -> bool:
    """Профиль относится к Discord: есть процесс Discord.exe
    либо discord в названии/доменах (покрывает и «Discord / Браузер»)."""
    if any("discord" in proc.lower() for proc in profile.processes):
        return True
    haystack = " ".join([profile.name, *profile.domains]).lower()
    return "discord" in haystack


def needs_voice_only_winws(profiles: list[Profile]) -> bool:
    """Нужен ли компактный winws.exe только под голосовой UDP Discord.

    Случай живого теста: Discord-профиль активен на ``byedpi``/``singbox``
    (десктопный Discord.exe открывается и грузит чаты), активных
    ``zapret``-профилей нет, но голос Discord идёт по UDP 50000-65535
    (STUN/RTC) — без winws.exe клиент застревал на «RTC Connecting».
    """
    if any(p.enabled and p.active_engine == ENGINE_ZAPRET for p in profiles):
        return False
    return any(
        p.enabled
        and p.active_engine in (ENGINE_BYEDPI, ENGINE_SINGBOX)
        and is_discord_profile(p)
        for p in profiles
    )


def is_browser_profile(profile: Profile) -> bool:
    """Профиль считается браузерным, если у него нет игровых ``.exe``
    либо название/домены совпадают с браузерными ключевыми словами
    (YouTube, RuTracker, Discord).
    """
    if not profile.processes:
        return True
    haystack = " ".join([profile.name, *profile.domains]).lower()
    return any(keyword in haystack for keyword in BROWSER_KEYWORDS)


class EngineError(RuntimeError):
    """Ошибка жизненного цикла движка (нет бинарника, не удалось запустить)."""


class ProcessManager:
    """Сборка конфигов и запуск/остановка всех движков."""

    def __init__(
        self,
        bin_dir: Path,
        hostlists_dir: Path,
        configs_dir: Path,
        settings_store: SettingsStore,
    ) -> None:
        self._bin_dir = Path(bin_dir)
        self._hostlists_dir = Path(hostlists_dir)
        self._configs_dir = Path(configs_dir)
        self._settings = settings_store
        self._lock = threading.RLock()
        self._updater = None

        self._zapret: subprocess.Popen | None = None
        self._byedpi: dict[str, subprocess.Popen] = {}
        self._singbox: subprocess.Popen | None = None

    # ------------------------------------------------------------------
    # Пути и доступность
    # ------------------------------------------------------------------
    @property
    def bin_dir(self) -> Path:
        return self._bin_dir

    @property
    def winws_path(self) -> Path:
        return self._bin_dir / "winws.exe"

    @property
    def ciadpi_path(self) -> Path:
        return self._bin_dir / "ciadpi.exe"

    @property
    def singbox_path(self) -> Path:
        return self._bin_dir / "sing-box.exe"

    @property
    def singbox_config_path(self) -> Path:
        return self._configs_dir / "sing-box.json"

    @property
    def rulesets_dir(self) -> Path:
        """Куда складываются локальные rule_set sing-box из баз апдейтера."""
        return self._configs_dir / "lists" / "ruleset"

    @property
    def settings(self) -> Settings:
        return self._settings.value

    def bind_updater(self, updater) -> None:
        """ProcessManager не владеет апдейтером — получает ссылку (для rule_set sing-box)."""
        self._updater = updater

    def engine_path(self, engine: str) -> Path:
        return {
            ENGINE_ZAPRET: self.winws_path,
            ENGINE_BYEDPI: self.ciadpi_path,
            ENGINE_SINGBOX: self.singbox_path,
        }[engine]

    def missing_engines(self, profiles: list[Profile]) -> list[str]:
        """Какие бинарники нужны активным профилям, но отсутствуют в bin/."""
        needed = {p.active_engine for p in profiles if p.enabled}
        return sorted(name for name in needed if not self.engine_path(name).is_file())

    def missing_files(self, profiles: list[Profile]) -> list[str]:
        """Какие файлы из ENGINE_REQUIRED_FILES исчезли из bin/.

        Покрывает и случай «удалили только DLL/драйвер WinDivert»: winws.exe
        при этом на месте, но движок всё равно не поднимется.
        """
        needed = {p.active_engine for p in profiles if p.enabled}
        # Гибридный режим: winws.exe под голосовой UDP Discord нужен,
        # даже если сам Discord-профиль работает на byedpi/sing-box.
        if needs_voice_only_winws(profiles):
            needed.add(ENGINE_ZAPRET)
        missing: list[str] = []
        for engine in sorted(needed):
            for name in ENGINE_REQUIRED_FILES.get(engine, ()):
                if not (self._bin_dir / name).is_file():
                    missing.append(name)
        return missing

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._is_running_locked()

    def _is_running_locked(self) -> bool:
        if self._zapret is not None and self._zapret.poll() is None:
            return True
        if self._singbox is not None and self._singbox.poll() is None:
            return True
        return any(proc.poll() is None for proc in self._byedpi.values())

    # ------------------------------------------------------------------
    # Hostlist'ы (zapret)
    # ------------------------------------------------------------------
    @property
    def telegram_ipset_path(self) -> Path:
        """Файл IP-подсетей дата-центров Telegram для --ipset winws.exe."""
        return self._configs_dir / "ipsets" / "telegram_dc.txt"

    def write_telegram_ipset(self) -> Path:
        """Создаёт configs/ipsets/telegram_dc.txt с CIDR-подсетями Telegram."""
        path = self.telegram_ipset_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(TELEGRAM_DC_CIDRS) + "\n", encoding="utf-8")
        return path

    def _telegram_block(self, profiles: list[Profile]) -> list[str]:
        """Блок MTProto для winws.exe, если среди активных профилей есть Telegram."""
        if not any(is_telegram_profile(p) for p in profiles if p.enabled):
            return []
        ipset = self.write_telegram_ipset()
        return ["--filter-tcp=80,443,5222", f"--ipset={ipset}", *TELEGRAM_MTPROTO_ARGS[1:]]

    def write_hostlists(self, profiles: list[Profile]) -> dict[str, Path]:
        """Создаёт по файлу hostlist на каждый активный zapret-профиль.

        Имя файла включает короткий ID профиля, поэтому одноимённые профили
        не затирают друг друга. Файлы неактивных профилей удаляются.
        """
        self._hostlists_dir.mkdir(parents=True, exist_ok=True)
        written: dict[str, Path] = {}
        keep: set[str] = set()

        for profile in profiles:
            if not profile.enabled or profile.active_engine != ENGINE_ZAPRET or not profile.domains:
                continue
            path = self._hostlists_dir / f"{profile.hostlist_stem}.txt"
            try:
                path.write_text("\n".join(profile.domains) + "\n", encoding="utf-8")
            except OSError as exc:
                raise EngineError(f"Не удалось записать hostlist {path.name}: {exc}") from exc
            written[profile.id] = path
            keep.add(path.name)

        for stale in self._hostlists_dir.glob("*.txt"):
            if stale.name not in keep:
                stale.unlink(missing_ok=True)

        return written

    def _write_hybrid_hostlist(self, profile: Profile) -> Path | None:
        """Создаёт hostlist-файл для гибридного профиля (hybrid_mode=True).

        Возвращает путь к файлу либо ``None``, если доменов нет или файл
        не удалось записать.
        """
        if not profile.domains:
            return None
        path = self._hostlists_dir / f"{profile.hostlist_stem}.txt"
        try:
            self._hostlists_dir.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(profile.domains) + "\n", encoding="utf-8")
        except OSError as exc:
            log.warning(
                "Не удалось записать hostlist для гибридного профиля %s: %s",
                profile.name, exc,
            )
            return None
        return path

    def _hybrid_quic_blocks(self, profiles: list[Profile], *, skip_discord: bool = False) -> list[str]:
        """UDP/QUIC-блоки для включённых профилей с ``hybrid_mode=True``.

        Гибридный режим: TCP/HTTPS идёт через ByeDPI/sing-box, а UDP/QUIC
        подавляется через Zapret — блок добавляется, даже если сам профиль
        работает не на zapret. Hostlist создаётся на диске
        (:meth:`_write_hybrid_hostlist`).

        ``skip_discord=True`` — Discord-профили пропускаются: их голосовой
        UDP-блок уже добавляется отдельно (``DISCORD_VOICE_UDP_ARGS``).
        """
        # QUIC-блок включаем только при наличии fake-файла: winws.exe
        # падает, если --dpi-desync-fake-quic указывает на отсутствующий файл.
        quic_fake_available = (self._bin_dir / QUIC_FAKE_FILE).is_file()
        blocks: list[str] = []
        for profile in profiles:
            if not profile.enabled or not profile.hybrid_mode:
                continue
            if skip_discord and is_discord_profile(profile):
                continue
            path = self._write_hybrid_hostlist(profile)
            if path is None:
                continue
            if quic_fake_available:
                blocks += ["--filter-udp=443", f"--hostlist={path}", *QUIC_BLOCK_ARGS, "--new"]
        return blocks

    # ------------------------------------------------------------------
    # Сборка команды zapret
    # ------------------------------------------------------------------
    def build_command(self, profiles: list[Profile]) -> list[str]:
        """Одна команда winws.exe: блоки профилей, разделённые ``--new``.

        Параметры десинхронизации живут **внутри** каждого блока, поэтому
        разные профили могут использовать разные стратегии.

        Глобальный ``--ipset=<файл>`` здесь **не** используется: в winws.exe
        он работает как AND-фильтр по IP назначения и полностью блокирует
        обработку ``--hostlist`` для сайтов, чьих IP нет в базах
        (например, RuTracker). Базы IP/CIDR подключаются только в sing-box
        через ``rule_set``.

        Этап 4А-2: если в настройках ``block_quic=True``, для каждого
        браузерного zapret-профиля добавляется дополнительный блок
        ``--filter-udp=443 --hostlist=<файл> --dpi-desync=fake
        --dpi-desync-repeats=6 --new`` — подавление QUIC (HTTP/3), чтобы
        браузеры не зависали на UDP 443 и переключались на TCP TLS.

        Гибридный режим (живой тест Discord.exe на ByeDPI ``--oob 1``):
        если активных zapret-профилей нет, но есть активный Discord-профиль
        на ``byedpi``/``singbox``, возвращается компактная команда
        ``winws.exe <GLOBAL_ARGS> <DISCORD_VOICE_UDP_ARGS>`` —
        голосовой UDP Discord (STUN/RTC) + TCP discord.media
        (2053/2083/2087/2096/8443), иначе клиент застревал
        на «RTC Connecting». Если команды нет вовсе — возвращается ``[]``.
        """
        hostlists = self.write_hostlists(profiles)
        # Telegram-блок winws.exe (MTProto по --ipset) нужен только когда
        # Telegram НЕ на sing-box: на sing-box трафик Telegram (домены и
        # CIDR дата-центров) уходит в туннель через build_config, и поднимать
        # ради него winws.exe/ciadpi.exe не нужно (см. задачу «Telegram строго
        # sing-box»). Профиль на zapret/byedpi по-прежнему получает блок.
        telegram_active = any(
            is_telegram_profile(p) and p.active_engine != ENGINE_SINGBOX
            for p in profiles if p.enabled
        )

        # Гибридный режим: winws.exe только под голосовой UDP Discord,
        # когда сам Discord работает через byedpi/sing-box.
        if not any(p.enabled and p.active_engine == ENGINE_ZAPRET for p in profiles):
            command: list[str] = []
            if needs_voice_only_winws(profiles):
                # Гибридный режим: GLOBAL_ARGS покрывают и UDP STUN/RTC,
                # и TCP-порты discord.media (2053/2083/2087/2096,8443),
                # которые фильтрует TCP-блок DISCORD_VOICE_UDP_ARGS.
                command = [str(self.winws_path), *self._wf_tcp_args(telegram_active), *DISCORD_VOICE_UDP_ARGS]
                if telegram_active:
                    command += self._telegram_block(profiles)
            elif telegram_active:
                # Telegram на byedpi/sing-box: winws.exe всё равно нужен для
                # MTProto-блока (Telegram.exe ходит по IP без TLS SNI).
                command = [str(self.winws_path), *self._wf_tcp_args(telegram_active)]
                command += self._telegram_block(profiles)
            # Гибридный режим: UDP/QUIC-блоки для hybrid-профилей (Discord
            # пропускаем — его голосовой блок уже добавлен выше).
            hybrid_blocks = self._hybrid_quic_blocks(profiles, skip_discord=True)
            if hybrid_blocks:
                if not command:
                    # QUIC-блоки без голосового блока Discord: winws.exe
                    # всё равно нужен префиксом, иначе команда начиналась
                    # бы с --filter-udp=443 без исполняемого файла.
                    command = [str(self.winws_path), *self._wf_tcp_args(telegram_active)]
                elif command[-1] != "--new":
                    command.append("--new")
                command += hybrid_blocks
            if not command:
                return []
            # Хвостовой --new — разделитель, а не аргумент последнего блока.
            if command and command[-1] == "--new":
                command.pop()
            return command

        command: list[str] = [str(self.winws_path), *self._wf_tcp_args(telegram_active)]
        block_quic = self.settings.block_quic
        # QUIC-блок включаем только при наличии fake-файла: winws.exe
        # падает, если --dpi-desync-fake-quic указывает на отсутствующий файл.
        quic_fake_available = (self._bin_dir / QUIC_FAKE_FILE).is_file()

        for profile in profiles:
            if not profile.enabled or profile.active_engine != ENGINE_ZAPRET:
                continue
            path = hostlists.get(profile.id)
            if path is None:
                log.debug("Профиль %r пропущен: нет доменов", profile.name)
                continue
            block = [f"--hostlist={path}", *self._strategy_args(profile)]
            command += [*block, "--new"]

            if block_quic and is_browser_profile(profile):
                if not quic_fake_available:
                    log.debug(
                        "QUIC-блок пропущен: %s отсутствует в %s",
                        QUIC_FAKE_FILE, self._bin_dir,
                    )
                    continue
                quic_block = ["--filter-udp=443", f"--hostlist={path}", *QUIC_BLOCK_ARGS]
                command += [*quic_block, "--new"]

        # Гибридный режим: для любого профиля с hybrid_mode=True добавляем
        # UDP/QUIC-блок через Zapret (даже если профиль работает на ByeDPI).
        # Hostlist для гибридного профиля создаётся на диске. Голосовой блок
        # Discord здесь НЕ дублируется — он добавляется один раз ниже.
        command += self._hybrid_quic_blocks(profiles)

        # MTProto Telegram: один блок на всю команду, если среди активных
        # профилей есть Telegram (Telegram.exe или telegram-домены).
        if telegram_active:
            command += self._telegram_block(profiles)

        # Голосовое/медиа UDP Discord: один блок на всю команду, если среди
        # активных профилей есть Discord (Discord.exe или discord-домены).
        # Блок не привязан к hostlist: фильтрует по L7 (discord,stun).
        if any(is_discord_profile(p) for p in profiles if p.enabled):
            command += [*DISCORD_VOICE_UDP_ARGS, "--new"]

        # Хвостовой --new — разделитель, а не аргумент последнего блока.
        if command and command[-1] == "--new":
            command.pop()
        return command

    @staticmethod
    def _wf_tcp_args(telegram_active: bool) -> list[str]:
        """GLOBAL_ARGS с --wf-tcp, дополненным портом 5222 при активном Telegram."""
        args: list[str] = []
        for arg in GLOBAL_ARGS:
            if arg.startswith("--wf-tcp=") and telegram_active:
                ports = arg.split("=", 1)[1]
                if "5222" not in ports.split(","):
                    arg = f"--wf-tcp={ports},5222"
            args.append(arg)
        return args

    def _strategy_args(self, profile: Profile) -> list[str]:
        """Аргументы стратегии профиля с фильтрацией недоступных файлов.

        Аргументы ``--dpi-desync-*-pattern=<файл>`` и ``--dpi-desync-fake-*=<файл>``
        отбрасываются, если соответствующий .bin отсутствует в bin/ — иначе
        winws.exe падает при запуске (аналогично QUIC-блоку в
        :meth:`build_command`). Покрытие: split-seqovl-pattern, fake-tls,
        fake-discord, fake-stun, fake-quic.
        """
        args: list[str] = []
        bin_prefixes = (
            "--dpi-desync-split-seqovl-pattern=",
            "--dpi-desync-fake-tls=",
            "--dpi-desync-fake-discord=",
            "--dpi-desync-fake-stun=",
            "--dpi-desync-fake-quic=",
        )
        for arg in profile.strategy_args:
            if arg.startswith(bin_prefixes):
                filename = arg.split("=", 1)[1]
                if not (self._bin_dir / filename).is_file():
                    log.debug(
                        "Аргумент %s пропущен: файл %s отсутствует в %s",
                        arg, filename, self._bin_dir,
                    )
                    continue
            args.append(arg)
        return args

    # ------------------------------------------------------------------
    # Порты ByeDPI
    # ------------------------------------------------------------------
    def assign_byedpi_ports(self, profiles: list[Profile]) -> list[Profile]:
        """Выдаёт каждому активному byedpi-профилю свободный локальный порт."""
        settings = self.settings
        used: set[int] = {settings.mixed_port}
        changed = False

        for profile in profiles:
            if not profile.enabled or profile.active_engine != ENGINE_BYEDPI:
                continue
            port = profile.local_port
            if port is None or not is_port_free("127.0.0.1", port) or port in used:
                allocated = allocate_port(
                    "127.0.0.1", settings.byedpi_port_start, settings.byedpi_port_end, used
                )
                if allocated is None:
                    raise EngineError(
                        f"Нет свободных портов в диапазоне "
                        f"{settings.byedpi_port_start}-{settings.byedpi_port_end} для ByeDPI"
                    )
                profile.local_port = allocated
                changed = True
            used.add(profile.local_port)

        if changed:
            for profile in profiles:
                if profile.enabled and profile.active_engine == ENGINE_BYEDPI:
                    self._settings_store_port(profile)
        return profiles

    def _settings_store_port(self, profile: Profile) -> None:
        """Сохраняет выданный порт через ProfileStore (вызывается из UI-потока)."""
        store = getattr(self, "_profile_store", None)
        if store is not None:
            store.update(profile.id, local_port=profile.local_port)

    def bind_profile_store(self, store) -> None:
        """ProcessManager не владеет хранилищем профилей — получает ссылку."""
        self._profile_store = store

    # ------------------------------------------------------------------
    # Запуск
    # ------------------------------------------------------------------
    def start(self, profiles: list[Profile]) -> None:
        """Полный перезапуск всех движков под текущий набор профилей.

        Если любой шаг падает — всё уже запущенное останавливается, чтобы
        не оставлять частично поднятые процессы (и занятые порты).
        """
        with self._lock:
            self.stop_locked()
            active = [p for p in profiles if p.enabled]
            if not active:
                log.info("Активных профилей нет — движки не запускаются")
                return

            missing = self.missing_files(profiles)
            if missing:
                # Сообщение уходит в статус-бар через EngineError →
                # _EngineWorker.failed → MainWindow._on_engine_failed.
                details = "; ".join(
                    f"Файл {name} отсутствует (возможно, удалён Защитником Windows). "
                    f"Добавьте папку программы в исключения"
                    for name in missing
                )
                raise EngineError(details)

            try:
                self.assign_byedpi_ports(profiles)
                self._start_zapret(profiles)
                self._start_byedpi(profiles)
                self._start_singbox(profiles)
            except EngineError:
                log.warning("Запуск движков прерван — откатываю уже запущенные процессы")
                self.stop_locked()
                raise
            except Exception:
                log.exception("Непредвиденная ошибка при запуске движков — откат")
                self.stop_locked()
                raise

    def _start_zapret(self, profiles: list[Profile]) -> None:
        # Вызывается всегда: build_command сам решает, нужна ли winws.exe —
        # полный набор блоков zapret, компактный UDP-only блок голосового
        # Discord (гибрид с byedpi/sing-box) или пустая команда (не запускаем).
        command = self.build_command(profiles)
        if not command:
            return
        log.info("Запуск zapret: %s", " ".join(command))
        self._zapret = self._spawn(command, self.winws_path, ENGINE_ZAPRET)

    def _start_byedpi(self, profiles: list[Profile]) -> None:
        for profile in profiles:
            if not profile.enabled or profile.active_engine != ENGINE_BYEDPI:
                continue
            port = profile.local_port
            if port is None:
                continue
            # ciadpi.exe: -i/--ip — адрес локального SOCKS5-сервера.
            # Флага -s здесь быть не должно: в ciadpi это --split (позиция
            # разрыва пакетов), а не адрес апстрима.
            command = [
                str(self.ciadpi_path),
                *BYEDPI_BASE_ARGS,
                "-p", str(port),
                *profile.strategy_args,
            ]
            log.info("Запуск ByeDPI для %r на порту %s", profile.name, port)
            self._byedpi[profile.id] = self._spawn(command, self.ciadpi_path, ENGINE_BYEDPI)

    def _start_singbox(self, profiles: list[Profile]) -> None:
        settings = self.settings
        if not is_port_free("127.0.0.1", settings.mixed_port):
            raise EngineError(
                f"Порт {settings.mixed_port} для локального прокси занят другим приложением. "
                "Освободите порт или измените его в настройках."
            )
        lists = self._updater.route_lists() if self._updater is not None else None
        config = build_config(profiles, settings, lists=lists, ruleset_dir=self.rulesets_dir)
        write_config(self.singbox_config_path, config)
        command = [str(self.singbox_path), "run", "-c", str(self.singbox_config_path)]
        log.info("Запуск sing-box с конфигом %s", self.singbox_config_path)
        self._singbox = self._spawn(command, self.singbox_path, ENGINE_SINGBOX)

    def _spawn(self, command: list[str], binary: Path, engine: str) -> subprocess.Popen:
        """Запускает движок с логом stderr и проверяет старт через 0.35 с.

        stderr перенаправляется в ``configs/logs/<engine>.log``: если процесс
        упал на старте (невалидные аргументы, отсутствующий файл и т.п.),
        последние строки лога попадают в текст ``EngineError`` и сбойные
        аргументы не маскируются «молча не работающим» движком.
        """
        log_dir = self._configs_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f"{engine}.log"
        try:
            log_file = open(log_path, "ab", buffering=0)
        except OSError as exc:
            raise EngineError(f"Не удалось открыть лог {log_path}: {exc}") from exc
        try:
            proc = subprocess.Popen(
                command,
                cwd=str(self._bin_dir),
                creationflags=CREATE_NO_WINDOW,
                stdout=log_file,
                stderr=log_file,
                stdin=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise EngineError(f"Не удалось запустить {binary.name}: {exc}") from exc
        finally:
            log_file.close()

        # Наблюдаемый старт: если движок уже завершился с ошибкой — читаем лог.
        time.sleep(0.35)
        if proc.poll() is not None and proc.returncode != 0:
            err_text = self._tail_log(log_path)
            raise EngineError(f"Движок {engine} завершился на старте: {err_text}")
        return proc

    @staticmethod
    def _tail_log(path: Path, lines: int = 15) -> str:
        """Последние ``lines`` строк лога (для текста EngineError)."""
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return "(лог пуст или недоступен)"
        tail = [line for line in text.splitlines() if line.strip()][-lines:]
        return " | ".join(tail) if tail else "(лог пуст)"

    # ------------------------------------------------------------------
    # Остановка
    # ------------------------------------------------------------------
    def stop(self) -> None:
        with self._lock:
            self.stop_locked()

    def stop_locked(self) -> None:
        for name, process in list(self._byedpi.items()):
            _terminate(process)
            del self._byedpi[name]
        _terminate(self._zapret)
        self._zapret = None
        _terminate(self._singbox)
        self._singbox = None
        self._stop_windivert_service()
        log.info("Все движки остановлены")

    @staticmethod
    def _stop_windivert_service() -> None:
        """Выгружает драйвер WinDivert64.sys из ядра: ``sc.exe stop WinDivert``.

        Вызов скрытый (CREATE_NO_WINDOW) и невидимый для пользователя:
        ошибки перехватываются — если служба не установлена, уже остановлена
        или остановка запрещена (нет прав), это не должно ронять остановку
        движков. Таймаут 3 с защищает от зависшего sc.exe.
        """
        try:
            result = subprocess.run(
                ["sc.exe", "stop", "WinDivert"],
                creationflags=CREATE_NO_WINDOW,
                capture_output=True,
                timeout=3,
            )
            if result.returncode == 0:
                log.info("Служба WinDivert остановлена — драйвер выгружен из ядра")
            else:
                # Ненулевой код — норма: служба отсутствует (1060) или уже
                # остановлена (1051/1062). Детали — в отладочный лог.
                log.debug(
                    "sc.exe stop WinDivert: код %d, вывод: %s",
                    result.returncode,
                    (result.stderr or result.stdout or b"").decode(
                        "utf-8", errors="replace"
                    ).strip(),
                )
        except subprocess.TimeoutExpired:
            log.warning("sc.exe stop WinDivert: таймаут 3 с — остановка пропущена")
        except OSError as exc:
            log.debug("sc.exe stop WinDivert не выполнен: %s", exc)

    def stop_engine(self, engine: str) -> None:
        """Останавливает один движок (используется при переключении профиля)."""
        with self._lock:
            if engine == ENGINE_ZAPRET:
                _terminate(self._zapret)
                self._zapret = None
            elif engine == ENGINE_BYEDPI:
                for process in self._byedpi.values():
                    _terminate(process)
                self._byedpi.clear()
            elif engine == ENGINE_SINGBOX:
                _terminate(self._singbox)
                self._singbox = None


def _terminate(process: subprocess.Popen | None) -> None:
    """Мягко, затем жёстко завершает процесс вместе с дочерними."""
    if process is None or process.poll() is not None:
        return
    try:
        ps_proc = psutil.Process(process.pid)
        for child in ps_proc.children(recursive=True):
            try:
                child.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass
        ps_proc.terminate()
        _, alive = psutil.wait_procs([ps_proc], timeout=3)
        for proc in alive:
            try:
                proc.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as exc:
        log.debug("Остановка через psutil не удалась: %s", exc)
        try:
            process.terminate()
            process.wait(timeout=3)
        except (subprocess.TimeoutExpired, OSError):
            try:
                process.kill()
            except OSError:
                pass


def port_in_use(host: str, port: int) -> bool:
    """Порт занят — удобно для проверок из UI."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.2)
        return sock.connect_ex((host, port)) == 0
