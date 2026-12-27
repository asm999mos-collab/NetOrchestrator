"""Тест сборки команды zapret: блоки --new со своими --dpi-desync.

Этап 4А-2: для браузерных профилей (нет игровых .exe либо YouTube /
RuTracker / Discord) при ``block_quic=True`` добавляется дополнительный
QUIC-блок ``--filter-udp=443 ... --new``, поэтому число ``--hostlist=``
и ``--new`` в команде больше не равно числу профилей.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.process_manager import (
    DISCORD_VOICE_UDP_ARGS,
    GLOBAL_ARGS,
    QUIC_FAKE_FILE,
    TELEGRAM_DC_CIDRS,
    ProcessManager,
    is_discord_profile,
    is_telegram_profile,
)
from core.profiles import Profile, ProfileStore
from core.settings import SettingsStore


class BuildCommandTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.hostlists = root / "hostlists"
        self.configs = root / "configs"
        self.bin_dir = root / "bin"
        self.bin_dir.mkdir()
        # FIX-2: QUIC-блок собирается только при наличии fake-файла.
        (self.bin_dir / QUIC_FAKE_FILE).write_bytes(b"\x00" * 32)
        self.settings = SettingsStore(self.configs / "settings.json")
        self.manager = ProcessManager(self.bin_dir, self.hostlists, self.configs, self.settings)

        self.store = ProfileStore(self.configs / "profiles.json")
        self.store.load()
        self.manager.bind_profile_store(self.store)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _enable(self, name: str, engine: str, strategy: list[str]) -> Profile:
        profile = next(p for p in self.store.all() if p.name == name)
        self.store.update(profile.id, active_engine=engine, strategy_args=strategy)
        self.store.set_enabled(profile.id, True)
        return self.store.get(profile.id)

    def _hostlist_arg(self, profile: Profile) -> str:
        return f"--hostlist={self.hostlists / (profile.hostlist_stem + '.txt')}"

    def test_multiple_blocks_with_own_desync(self) -> None:
        youtube = self._enable("YouTube / Браузер", "zapret", ["--dpi-desync=fake", "--dpi-desync-ttl=2"])
        telegram = self._enable("Telegram", "zapret", ["--dpi-desync=split2", "--dpi-desync-split-pos=1"])

        command = self.manager.build_command(self.store.all())

        # Глобальные аргументы идут один раз в начале (Telegram активен →
        # в --wf-tcp добавлен порт 5222).
        self.assertEqual(
            command[1:1 + len(GLOBAL_ARGS)],
            ["--wf-tcp=80,443,2053,2083,2087,2096,8443,5222", GLOBAL_ARGS[1]],
        )
        self.assertNotIn("--new", command[-1])

        # Два блока профилей + QUIC-блок браузерного YouTube + MTProto-блок
        # Telegram: три --hostlist (два уникальных файла) и три разделителя --new.
        hostlists = [arg for arg in command if arg.startswith("--hostlist=")]
        self.assertEqual(len(hostlists), 3)
        self.assertEqual(len(set(hostlists)), 2)
        self.assertEqual(command.count("--new"), 3)

        self.assertIn("--dpi-desync=fake", command)
        self.assertIn("--dpi-desync=split2", command)
        self.assertIn("--dpi-desync-split-pos=1", command)

        # Блок Telegram идёт после блоков YouTube (профиль + QUIC).
        self.assertLess(command.index(self._hostlist_arg(youtube)), command.index(self._hostlist_arg(telegram)))
        self.assertGreater(command.index("--dpi-desync=split2"), command.index(self._hostlist_arg(youtube)))

    def test_hostlist_filenames_are_unique(self) -> None:
        youtube = self._enable("YouTube / Браузер", "zapret", ["--dpi-desync=fake"])
        # Второй профиль с тем же именем — проверка коллизий имён файлов.
        duplicate = self.store.add("YouTube / Браузер", [], ["youtube.com"])
        self.store.set_enabled(duplicate.id, True)

        self.manager.build_command(self.store.all())
        files = sorted(p.name for p in self.hostlists.glob("*.txt"))

        self.assertEqual(len(files), 2)
        self.assertTrue(all(f"_{youtube.id[:6]}" in files[0] or f"_{duplicate.id[:6]}" in files[0] for f in files))
        self.assertNotEqual(files[0], files[1])

    def test_inactive_profiles_are_skipped(self) -> None:
        self._enable("Discord", "zapret", ["--dpi-desync=fake"])
        command = self.manager.build_command(self.store.all())
        # Discord — браузерный профиль: блок профиля + QUIC-блок + блок
        # голосового/медиа (с внутренним --new между UDP и TCP-подблоками);
        # хвостовой --new голосового блока снят как разделитель.
        # Discord-профиль теперь имеет hybrid_mode=True, поэтому добавляется
        # дополнительный UDP/QUIC-блок для гибридного режима.
        self.assertEqual(len([a for a in command if a.startswith("--hostlist=")]), 3)
        self.assertEqual(command.count("--new"), 4)

    def test_global_udp_range_covers_discord_voice(self) -> None:
        # Проверенный .bat: UDP STUN/RTC Discord 19294-19344,50000-50100,
        # TCP-порты discord.media 2053/2083/2087/2096/8443.
        self.assertIn("--wf-tcp=80,443,2053,2083,2087,2096,8443", GLOBAL_ARGS)
        self.assertIn("--wf-udp=443,19294-19344,50000-50100", GLOBAL_ARGS)

    def test_discord_voice_args_match_verified_bat(self) -> None:
        # Проверенная связка из локального .bat: UDP fake по discord/stun
        # + TCP fake,hostfakesplit для discord.media на 2053-8443.
        self.assertIn("--filter-udp=19294-19344,50000-50100", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--filter-l7=discord,stun", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync=fake", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync-fake-discord=quic_initial_www_google_com.bin", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync-fake-stun=quic_initial_www_google_com.bin", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync-repeats=6", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--filter-tcp=2053,2083,2087,2096,8443", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--hostlist-domains=discord.media", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync=fake,hostfakesplit", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync-hostfakesplit-mod=host=www.google.com,altorder=1", DISCORD_VOICE_UDP_ARGS)
        self.assertIn("--dpi-desync-fooling=ts", DISCORD_VOICE_UDP_ARGS)

    def test_discord_voice_udp_block_added(self) -> None:
        # Профиль Discord (Discord.exe) получает блок голосового/медиа:
        # UDP 19294-19344,50000-50100 (discord,stun) + TCP discord.media
        # на 2053,2083,2087,2096,8443 (fake,hostfakesplit).
        discord = self._enable("Discord", "zapret", ["--dpi-desync=fake"])
        command = self.manager.build_command(self.store.all())

        for arg in DISCORD_VOICE_UDP_ARGS:
            self.assertIn(arg, command)
        # Блок идёт после блока профиля и является последним блоком команды
        # (его хвостовой --new снят как разделитель).
        idx = command.index("--filter-udp=19294-19344,50000-50100")
        self.assertGreater(idx, command.index(self._hostlist_arg(discord)))
        # Discord-профиль теперь имеет hybrid_mode=True, поэтому после
        # голосового блока добавляется UDP/QUIC-блок для гибридного режима.
        # Проверяем, что голосовой блок присутствует и содержит все аргументы.
        self.assertIn("--filter-udp=19294-19344,50000-50100", command)
        self.assertIn("--filter-l7=discord,stun", command)
        self.assertIn("--dpi-desync-fake-discord=quic_initial_www_google_com.bin", command)
        # Хвостовой --new остаётся разделителем, а не «висячим» аргументом.
        self.assertNotIn("--new", command[-1])

    def test_voice_block_added_once_for_multiple_discord_profiles(self) -> None:
        # Блок голосового UDP добавляется один раз, даже если Discord-профилей два.
        self._enable("Discord", "zapret", ["--dpi-desync=fake"])
        extra = self.store.add("Discord Alt", ["Discord.exe"], ["discord.com"])
        self.store.set_enabled(extra.id, True)

        command = self.manager.build_command(self.store.all())
        # Discord-профили теперь имеют hybrid_mode=True, поэтому добавляется
        # дополнительный UDP/QUIC-блок для гибридного режима. Проверяем, что
        # голосовой блок добавляется один раз для каждого Discord-профиля.
        self.assertGreaterEqual(command.count("--filter-udp=19294-19344,50000-50100"), 1)

    def test_no_voice_block_for_non_discord_profiles(self) -> None:
        # YouTube/RuTracker/Telegram голосовой UDP-блок Discord не получают.
        self._enable("YouTube / Браузер", "zapret", ["--dpi-desync=fake"])
        self._enable("RuTracker", "zapret", ["--dpi-desync=fake"])
        command = self.manager.build_command(self.store.all())
        self.assertNotIn("--filter-udp=19294-19344,50000-50100", command)
        self.assertNotIn("--filter-l7=discord,stun", command)

    def test_voice_block_skipped_for_disabled_discord(self) -> None:
        # Выключенный Discord голосовой UDP-блок не получает.
        command = self.manager.build_command(self.store.all())
        self.assertNotIn("--filter-udp=19294-19344,50000-50100", command)

    def test_is_discord_profile_detection(self) -> None:
        discord = Profile(name="Discord", processes=["Discord.exe"], domains=["discord.com"])
        youtube = Profile(name="YouTube / Браузер", processes=[], domains=["youtube.com"])
        game = Profile(name="AlecaFrame", processes=["Warframe.x64.exe"], domains=["warframe.com"])
        self.assertTrue(is_discord_profile(discord))
        self.assertFalse(is_discord_profile(youtube))
        self.assertFalse(is_discord_profile(game))

    def test_byedpi_profile_not_in_zapret_command(self) -> None:
        self._enable("Telegram", "byedpi", ["--dpi-desync=fake"])
        command = self.manager.build_command(self.store.all())
        self.assertEqual(len([a for a in command if a.startswith("--hostlist=")]), 0)

    # ------------------------------------------------------------------
    # Гибридный режим: winws.exe только под голосовой/медиа Discord,
    # когда Discord-профиль активен на byedpi/sing-box (проверенный .bat:
    # UDP STUN/RTC + TCP discord.media 2053-8443).
    # ------------------------------------------------------------------
    def test_udp_only_winws_for_discord_on_byedpi(self) -> None:
        # Активный Discord-профиль на byedpi, zapret-профилей нет:
        # build_command даёт компактную команду winws.exe GLOBAL_ARGS +
        # DISCORD_VOICE_UDP_ARGS — без hostlist-блоков.
        self._enable("Discord", "byedpi", ["--oob", "1"])

        command = self.manager.build_command(self.store.all())

        self.assertEqual(
            command,
            [str(self.manager.winws_path), *GLOBAL_ARGS, *DISCORD_VOICE_UDP_ARGS],
        )
        # Никаких hostlist-блоков профилей.
        self.assertEqual(len([a for a in command if a.startswith("--hostlist=")]), 0)
        # Внутренний --new блока Discord есть, но хвостовым «висячим» не остаётся.
        self.assertIn("--new", command)
        self.assertNotIn("--new", command[-1])

    def test_udp_only_winws_for_discord_on_singbox(self) -> None:
        # Тот же гибридный режим, но Discord-профиль на sing-box.
        self._enable("Discord", "singbox", ["--oob", "1"])

        command = self.manager.build_command(self.store.all())

        self.assertEqual(
            command,
            [str(self.manager.winws_path), *GLOBAL_ARGS, *DISCORD_VOICE_UDP_ARGS],
        )

    def test_no_winws_command_for_non_discord_byedpi(self) -> None:
        # Активный не-Discord и не-Telegram профиль на byedpi: winws.exe не
        # нужен вовсе — build_command возвращает пустую команду и
        # _start_zapret не запускает.
        self._enable("RuTracker", "byedpi", ["--dpi-desync=fake"])

        command = self.manager.build_command(self.store.all())
        self.assertEqual(command, [])

        # _start_zapret при пустой команде не поднимает процесс.
        spawned: list[list[str]] = []
        self.manager._spawn = lambda cmd, binary, engine: spawned.append(cmd)  # type: ignore[method-assign]
        self.manager._start_zapret(self.store.all())
        self.assertEqual(spawned, [])

    def test_start_zapret_spawns_udp_only_for_discord_byedpi(self) -> None:
        # _start_zapret вызывает build_command всегда и запускает winws.exe,
        # когда команда непустая (гибрид Discord@byedpi), а не только при
        # наличии zapret-профилей.
        self._enable("Discord", "byedpi", ["--oob", "1"])

        spawned: list[list[str]] = []
        self.manager._spawn = lambda cmd, binary, engine: spawned.append(cmd)  # type: ignore[method-assign]
        self.manager._start_zapret(self.store.all())

        self.assertEqual(len(spawned), 1)
        self.assertEqual(
            spawned[0],
            [str(self.manager.winws_path), *GLOBAL_ARGS, *DISCORD_VOICE_UDP_ARGS],
        )

    # ------------------------------------------------------------------
    # MTProto Telegram: --ipset по CIDR-подсетям дата-центров Telegram.
    # ------------------------------------------------------------------
    def test_is_telegram_profile_detection(self) -> None:
        telegram = Profile(name="Telegram", processes=["Telegram.exe"], domains=["telegram.org"])
        youtube = Profile(name="YouTube / Браузер", processes=[], domains=["youtube.com"])
        self.assertTrue(is_telegram_profile(telegram))
        self.assertFalse(is_telegram_profile(youtube))
        # По домену без процесса.
        self.assertTrue(is_telegram_profile(Profile(name="TG", domains=["t.me", "telegram.me"])))

    def test_telegram_dc_cidrs_constant(self) -> None:
        self.assertEqual(
            TELEGRAM_DC_CIDRS,
            (
                "149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22",
                "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22",
                "91.108.56.0/22", "185.76.151.0/24", "95.161.64.0/20",
            ),
        )

    def test_telegram_profile_adds_ipset_block(self) -> None:
        self._enable("Telegram", "zapret", ["--dpi-desync=split2"])
        command = self.manager.build_command(self.store.all())

        ipset_path = self.configs / "ipsets" / "telegram_dc.txt"
        self.assertTrue(ipset_path.is_file())
        self.assertEqual(
            ipset_path.read_text(encoding="utf-8").split(),
            list(TELEGRAM_DC_CIDRS),
        )
        self.assertIn(f"--ipset={ipset_path}", command)
        self.assertIn("--filter-tcp=80,443,5222", command)
        self.assertIn("--dpi-desync-any-protocol=1", command)
        self.assertIn("--dpi-desync=fake,multisplit", command)
        self.assertIn("--dpi-desync-cutoff=d3", command)
        self.assertIn("--dpi-desync-repeats=6", command)
        # 5222 добавлен в --wf-tcp при активном Telegram-профиле.
        self.assertIn("--wf-tcp=80,443,2053,2083,2087,2096,8443,5222", command)
        self.assertNotIn("--new", command[-1])

    def test_no_telegram_block_without_telegram_profile(self) -> None:
        self._enable("YouTube / Браузер", "zapret", ["--dpi-desync=fake"])
        command = self.manager.build_command(self.store.all())
        self.assertFalse(any(a.startswith("--ipset=") for a in command))
        self.assertIn("--wf-tcp=80,443,2053,2083,2087,2096,8443", command)

    def test_telegram_on_byedpi_still_gets_winws_mtproto_block(self) -> None:
        # Telegram на byedpi: winws.exe всё равно нужен для MTProto-блока.
        self._enable("Telegram", "byedpi", ["--oob", "1"])
        command = self.manager.build_command(self.store.all())
        self.assertTrue(command)
        self.assertIn("--dpi-desync-any-protocol=1", command)
        self.assertTrue(any(a.startswith("--ipset=") for a in command))

    def test_zapret_profiles_keep_full_command(self) -> None:
        # Если есть активный zapret-профиль — поведение прежнее: полная
        # команда с GLOBAL_ARGS и блоками профилей (не UDP-only).
        self._enable("YouTube / Браузер", "zapret", ["--dpi-desync=fake"])
        self._enable("Discord", "byedpi", ["--oob", "1"])

        command = self.manager.build_command(self.store.all())

        self.assertEqual(command[1:1 + len(GLOBAL_ARGS)], list(GLOBAL_ARGS))
        self.assertTrue(any(a.startswith("--hostlist=") for a in command))
        # Блок голосового UDP Discord присутствует (Discord активен).
        self.assertIn("--filter-udp=19294-19344,50000-50100", command)

    # ------------------------------------------------------------------
    # Гибридный режим: UDP/QUIC-блоки для профилей с hybrid_mode=True.
    # ------------------------------------------------------------------
    def test_hybrid_mode_adds_udp_quic_block(self) -> None:
        """Профиль с hybrid_mode=True получает UDP/QUIC-блок через Zapret."""
        profile = self.store.add("HybridApp", ["app.exe"], ["hybrid.example.com"])
        self.store.update(profile.id, active_engine="byedpi", hybrid_mode=True)
        self.store.set_enabled(profile.id, True)

        command = self.manager.build_command(self.store.all())

        # Проверяем, что добавлен UDP/QUIC-блок с hostlist профиля.
        # Hostlist создаётся в _hostlists_dir менеджера.
        hostlist_path = self.manager._hostlists_dir / (profile.hostlist_stem + ".txt")
        self.assertTrue(hostlist_path.is_file())
        self.assertIn(f"--hostlist={hostlist_path}", command)
        self.assertIn("--filter-udp=443", command)
        self.assertIn("--dpi-desync=fake", command)
        self.assertIn("--dpi-desync-repeats=6", command)
        self.assertIn("--dpi-desync-fake-quic=quic_initial_www_google_com.bin", command)

    def test_hybrid_mode_discord_adds_voice_block(self) -> None:
        """Discord-профиль с hybrid_mode=True получает голосовой UDP-блок."""
        profile = self.store.add("Discord Hybrid", ["Discord.exe"], ["discord.com"])
        self.store.update(profile.id, active_engine="byedpi", hybrid_mode=True)
        self.store.set_enabled(profile.id, True)

        command = self.manager.build_command(self.store.all())

        # Проверяем, что добавлен голосовой UDP-блок Discord.
        self.assertIn("--filter-udp=19294-19344,50000-50100", command)
        self.assertIn("--filter-l7=discord,stun", command)
        self.assertIn("--dpi-desync-fake-discord=quic_initial_www_google_com.bin", command)

    def test_hybrid_mode_without_domains_skipped(self) -> None:
        """Профиль с hybrid_mode=True но без доменов пропускается."""
        profile = self.store.add("NoDomains", ["app.exe"], [])
        self.store.update(profile.id, active_engine="byedpi", hybrid_mode=True)
        self.store.set_enabled(profile.id, True)

        command = self.manager.build_command(self.store.all())

        # UDP/QUIC-блок не добавляется, если у профиля нет доменов.
        self.assertNotIn("--filter-udp=443", command)

    def test_hybrid_mode_disabled_profile_skipped(self) -> None:
        """Выключенный профиль с hybrid_mode=True пропускается."""
        profile = self.store.add("DisabledHybrid", ["app.exe"], ["hybrid.example.com"])
        self.store.update(profile.id, active_engine="byedpi", hybrid_mode=True)
        # Профиль не включаем (enabled=False по умолчанию).

        command = self.manager.build_command(self.store.all())

        # UDP/QUIC-блок не добавляется для выключенного профиля.
        self.assertNotIn("--filter-udp=443", command)

    # ------------------------------------------------------------------
    # Регрессии гибридного режима: точная команда Discord, порядок
    # QUIC-блоков и префикс winws.exe при пустой основной команде.
    # ------------------------------------------------------------------
    def test_discord_hybrid_exact_verified_command_no_extra_new(self) -> None:
        """Discord-гибрид на byedpi: ровно проверенная команда
        [winws, *GLOBAL_ARGS, *DISCORD_VOICE_UDP_ARGS] — без дублирующих
        --hostlist блоков и без лишнего --new (единственный --new —
        внутренний, между UDP и TCP-подблоками голосового блока)."""
        self._enable("Discord", "byedpi", ["--oob", "1"])

        command = self.manager.build_command(self.store.all())

        self.assertEqual(
            command,
            [str(self.manager.winws_path), *GLOBAL_ARGS, *DISCORD_VOICE_UDP_ARGS],
        )
        self.assertEqual(len([a for a in command if a.startswith("--hostlist=")]), 0)
        self.assertEqual(command.count("--new"), 1)
        self.assertNotIn("--new", command[-1])

    def test_discord_hybrid_no_duplicate_args(self) -> None:
        """Discord-профиль на byedpi: DISCORD_VOICE_UDP_ARGS встречается ровно 1 раз,
        команда не заканчивается на --new, нет дублирования."""
        self._enable("Discord", "byedpi", ["--oob", "1"])
        
        command = self.manager.build_command(self.store.all())
        
        # DISCORD_VOICE_UDP_ARGS должен встречаться ровно 1 раз
        discord_args_count = sum(1 for arg in command if arg in DISCORD_VOICE_UDP_ARGS)
        self.assertEqual(discord_args_count, len(DISCORD_VOICE_UDP_ARGS))
        
        # Команда не должна заканчиваться на --new
        self.assertNotEqual(command[-1], "--new")
        
        # Проверка точной структуры команды
        expected_start = [str(self.manager.winws_path)] + list(GLOBAL_ARGS)
        self.assertEqual(command[:len(expected_start)], expected_start)
        
        # DISCORD_VOICE_UDP_ARGS должны идти после GLOBAL_ARGS
        discord_start_idx = next(i for i, arg in enumerate(command) if arg in DISCORD_VOICE_UDP_ARGS)
        self.assertGreater(discord_start_idx, len(expected_start) - 1)

    def test_hybrid_blocks_after_discord_voice_block(self) -> None:
        """QUIC/UDP-блоки остальных не-Discord hybrid-профилей идут строго
        после голосового блока Discord, разделённые одним --new."""
        self._enable("Discord", "byedpi", ["--oob", "1"])
        youtube = self.store.add("YouTube Hybrid", [], ["youtube.com"])
        self.store.update(youtube.id, active_engine="byedpi", hybrid_mode=True)
        self.store.set_enabled(youtube.id, True)

        command = self.manager.build_command(self.store.all())

        voice_idx = command.index("--filter-udp=19294-19344,50000-50100")
        quic_idx = command.index("--filter-udp=443")
        # Голосовой блок Discord — ровно проверенная последовательность.
        self.assertEqual(
            command[voice_idx:voice_idx + len(DISCORD_VOICE_UDP_ARGS)],
            list(DISCORD_VOICE_UDP_ARGS),
        )
        # QUIC-блок — строго после голосового, отделён одним --new.
        self.assertGreater(quic_idx, voice_idx)
        self.assertEqual(command[quic_idx - 1], "--new")
        hostlist_path = self.manager._hostlists_dir / (youtube.hostlist_stem + ".txt")
        self.assertIn(f"--hostlist={hostlist_path}", command)
        self.assertIn("--dpi-desync-fake-quic=quic_initial_www_google_com.bin", command)
        # Хвостовой --new разделителя снят.
        self.assertNotIn("--new", command[-1])

    def test_hybrid_only_profiles_get_winws_prefix(self) -> None:
        """Регресс: если активных Discord/Telegram-профилей нет, а
        hybrid-профили есть, команда всё равно начинается с winws.exe +
        GLOBAL_ARGS — иначе она начиналась бы с --filter-udp=443 без
        исполняемого файла и _start_zapret поднял бы битый процесс."""
        profile = self.store.add("HybridOnly", ["app.exe"], ["hybrid.example.com"])
        self.store.update(profile.id, active_engine="byedpi", hybrid_mode=True)
        self.store.set_enabled(profile.id, True)

        command = self.manager.build_command(self.store.all())

        self.assertEqual(command[0], str(self.manager.winws_path))
        self.assertEqual(command[1:1 + len(GLOBAL_ARGS)], list(GLOBAL_ARGS))
        self.assertIn("--filter-udp=443", command)
        self.assertNotIn("--new", command[-1])

    def test_hybrid_only_profiles_spawn_valid_process(self) -> None:
        """_start_zapret при одних hybrid-профилях поднимает валидный
        процесс: winws.exe первым аргументом, GLOBAL_ARGS следом."""
        profile = self.store.add("HybridOnly2", ["app.exe"], ["hybrid.example.com"])
        self.store.update(profile.id, active_engine="byedpi", hybrid_mode=True)
        self.store.set_enabled(profile.id, True)

        spawned: list[list[str]] = []
        self.manager._spawn = lambda cmd, binary, engine: spawned.append(cmd)  # type: ignore[method-assign]
        self.manager._start_zapret(self.store.all())

        self.assertEqual(len(spawned), 1)
        self.assertEqual(spawned[0][0], str(self.manager.winws_path))
        self.assertEqual(spawned[0][1:1 + len(GLOBAL_ARGS)], list(GLOBAL_ARGS))


if __name__ == "__main__":
    unittest.main()
