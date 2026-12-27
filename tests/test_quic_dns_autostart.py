"""Этап 4А-2: подавление QUIC, детектор DNS-заглушек, автозапуск и экспорт/импорт.

* QUIC-блок ``--filter-udp=443 ...`` в команде zapret при ``block_quic=True/False``;
* детектор DNS-заглушек (loopback / private / link-local) с моком ``socket.getaddrinfo``;
* формирование аргументов ``schtasks`` для автозапуска (create/delete/query);
* экспорт/импорт настроек и профилей единым JSON-файлом.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import checker
from core.checker import check_dns_not_stubbed, quick_check
from core.process_manager import QUIC_FAKE_FILE, ProcessManager
from core.profiles import Profile, ProfileStore
from core.settings import (
    AUTOSTART_TASK_NAME,
    CREATE_NO_WINDOW,
    EXPORT_VERSION,
    Settings,
    SettingsStore,
    build_autostart_create_args,
    build_autostart_delete_args,
    build_autostart_query_args,
    build_export_payload,
    disable_autostart,
    enable_autostart,
    export_settings_file,
    import_settings_file,
    is_autostart_enabled,
    parse_import_payload,
)


def _addrinfo(ip: str) -> list:
    """Имитация результата socket.getaddrinfo для IPv4-адреса."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]


class _FakeResponse:
    status_code = 200


class _FakeStreamResponse:
    """Мок потокового ответа httpx: честный EOF до накопления 64 КБ."""

    status_code = 200

    def __enter__(self):
        return self

    def __exit__(self, *args) -> bool:
        return False

    def iter_bytes(self, chunk_size=None):
        # Маленькая главная страница: сервер отдал весь ответ целиком.
        yield b"<html>ok</html>"


class _FakeClient:
    """Мок httpx.Client: не ходит в сеть, всегда отвечает 200."""

    def __init__(self, *args, **kwargs) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args) -> bool:
        return False

    def head(self, url):
        return _FakeResponse()

    def stream(self, method, url):
        return _FakeStreamResponse()


# ----------------------------------------------------------------------
# 1. Подавление QUIC (HTTP/3) в команде zapret
# ----------------------------------------------------------------------
class QuicBlockTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.hostlists = root / "hostlists"
        self.configs = root / "configs"
        self.bin_dir = root / "bin"
        self.bin_dir.mkdir()
        # FIX-2: QUIC-блок включается только при наличии fake-файла.
        (self.bin_dir / QUIC_FAKE_FILE).write_bytes(b"\x00" * 32)
        self.settings = SettingsStore(self.configs / "settings.json")
        self.manager = ProcessManager(self.bin_dir, self.hostlists, self.configs, self.settings)
        self.store = ProfileStore(self.configs / "profiles.json")
        self.store.load()
        self.manager.bind_profile_store(self.store)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _enable(self, name: str) -> Profile:
        profile = next(p for p in self.store.all() if p.name == name)
        self.store.set_enabled(profile.id, True)
        return self.store.get(profile.id)

    def _hostlist_arg(self, profile: Profile) -> str:
        return f"--hostlist={self.hostlists / (profile.hostlist_stem + '.txt')}"

    def test_quic_block_added_for_browser_profile(self) -> None:
        # YouTube — браузерный профиль (нет игровых .exe), block_quic по умолчанию True.
        # По умолчанию YouTube теперь идёт через ByeDPI — QUIC-блок это
        # возможность zapret, поэтому профиль явно переводится на zapret.
        youtube = self._enable("YouTube / Браузер")
        self.store.update(youtube.id, active_engine="zapret")
        command = self.manager.build_command(self.store.all())

        self.assertIn("--filter-udp=443", command)
        idx = command.index("--filter-udp=443")
        # Блок: --filter-udp=443 --hostlist=<файл> --dpi-desync=fake
        #       --dpi-desync-repeats=6 --dpi-desync-fake-quic=<файл> [--new]
        self.assertEqual(command[idx + 1], self._hostlist_arg(youtube))
        self.assertEqual(command[idx + 2], "--dpi-desync=fake")
        self.assertEqual(command[idx + 3], "--dpi-desync-repeats=6")
        # FIX-2: fake-файл для QUIC-десинхронизации обязателен в блоке.
        self.assertEqual(command[idx + 4], f"--dpi-desync-fake-quic={QUIC_FAKE_FILE}")
        # Хвостовой --new — разделитель: если QUIC-блок последний, он снят.
        self.assertTrue(idx + 5 == len(command) or command[idx + 5] == "--new")
        # QUIC-блок идёт после блока профиля.
        self.assertGreater(idx, command.index(self._hostlist_arg(youtube)))
        self.assertNotIn("--new", command[-1])

    def test_quic_block_skipped_without_fake_file(self) -> None:
        # FIX-2: без bin/quic_initial_www_google_com.bin winws.exe упал бы,
        # поэтому QUIC-блок (и --dpi-desync-fake-quic) не добавляется вовсе.
        (self.bin_dir / QUIC_FAKE_FILE).unlink()
        youtube = self._enable("YouTube / Браузер")
        # QUIC-блок — возможность zapret: профиль явно на zapret-движке.
        self.store.update(youtube.id, active_engine="zapret")
        command = self.manager.build_command(self.store.all())
        self.assertNotIn("--filter-udp=443", command)
        self.assertFalse(any(a.startswith("--dpi-desync-fake-quic") for a in command))
        # Блок профиля при этом остаётся.
        self.assertIn(self._hostlist_arg(youtube), command)

    def test_quic_block_disabled_by_setting(self) -> None:
        self.settings.save(block_quic=False)
        self._enable("YouTube / Браузер")
        command = self.manager.build_command(self.store.all())
        self.assertNotIn("--filter-udp=443", command)
        self.assertNotIn("--dpi-desync-repeats=6", command)

    def test_no_quic_block_for_game_profile(self) -> None:
        # AlecaFrame: есть игровые .exe и нет браузерных ключевых слов.
        self._enable("AlecaFrame")
        command = self.manager.build_command(self.store.all())
        self.assertNotIn("--filter-udp=443", command)

    def test_quic_block_for_discord_despite_exe(self) -> None:
        # Discord имеет Discord.exe, но входит в список браузерных доменов.
        # QUIC-блок — возможность zapret, а Discord по умолчанию теперь
        # идёт через ByeDPI, поэтому явно переводим профиль на zapret.
        discord = self._enable("Discord")
        self.store.update(discord.id, active_engine="zapret")
        command = self.manager.build_command(self.store.all())
        self.assertIn("--filter-udp=443", command)

    def test_quic_block_only_for_enabled_zapret_profiles(self) -> None:
        # Выключенный браузерный профиль QUIC-блока не получает.
        command = self.manager.build_command(self.store.all())
        self.assertNotIn("--filter-udp=443", command)


# ----------------------------------------------------------------------
# 2. Детектор DNS-заглушек (DNS poisoning)
# ----------------------------------------------------------------------
class DnsStubDetectorTest(unittest.TestCase):
    def test_loopback_is_stub(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("127.0.0.1")):
            self.assertFalse(check_dns_not_stubbed("youtube.com"))
            self.assertFalse(quick_check("https://www.youtube.com/generate_204"))

    def test_private_10x_is_stub(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("10.1.2.3")):
            self.assertFalse(check_dns_not_stubbed("rutracker.org"))
            self.assertFalse(quick_check("https://rutracker.org"))

    def test_private_192_168_is_stub(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("192.168.1.50")):
            self.assertFalse(check_dns_not_stubbed("discord.com"))

    def test_link_local_is_stub(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("169.254.10.10")):
            self.assertFalse(check_dns_not_stubbed("example.com"))

    def test_unspecified_and_ipv6_loopback_are_stub(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("0.0.0.0")):
            self.assertFalse(check_dns_not_stubbed("example.com"))
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0))]):
            self.assertFalse(check_dns_not_stubbed("example.com"))

    def test_public_ip_is_not_stub(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("93.184.216.34")):
            self.assertTrue(check_dns_not_stubbed("example.com"))

    def test_gaierror_is_not_stub_and_quick_check_false(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("nodename nor servname provided")):
            self.assertFalse(check_dns_not_stubbed("example.com"))
            with mock.patch("httpx.Client") as client_mock:
                self.assertFalse(quick_check("https://example.com"))
                client_mock.assert_not_called()

    def test_stub_short_circuits_http_request(self) -> None:
        # При DNS-заглушке HTTP-запрос выполняться не должен.
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("127.0.0.1")):
            with mock.patch("httpx.Client") as client_mock:
                self.assertFalse(quick_check("https://www.youtube.com/generate_204"))
                client_mock.assert_not_called()

    def test_public_ip_proceeds_to_http(self) -> None:
        with mock.patch("socket.getaddrinfo", return_value=_addrinfo("93.184.216.34")):
            with mock.patch("httpx.Client", _FakeClient):
                self.assertTrue(quick_check("https://example.com"))

    def test_proxy_check_skips_dns_stub_detection(self) -> None:
        # Через прокси резолвит прокси-сервер, а не локальный DNS:
        # getaddrinfo не вызывается вовсе.
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("не должен вызываться")):
            with mock.patch("httpx.Client", _FakeClient):
                self.assertTrue(quick_check("https://example.com", proxy_url="socks5h://127.0.0.1:1080"))


# ----------------------------------------------------------------------
# 3. Автозапуск: аргументы schtasks
# ----------------------------------------------------------------------
class AutostartArgsTest(unittest.TestCase):
    def test_create_args_structure(self) -> None:
        args = build_autostart_create_args()
        self.assertEqual(args[0], "schtasks")
        self.assertEqual(args[1], "/create")
        self.assertEqual(args[args.index("/tn") + 1], AUTOSTART_TASK_NAME)
        self.assertEqual(args[args.index("/sc") + 1], "onlogon")
        self.assertEqual(args[args.index("/rl") + 1], "highest")
        self.assertEqual(args[-1], "/f")
        target = args[args.index("/tr") + 1]
        self.assertTrue(target.startswith('"') and target.endswith('"'))

    def test_create_args_frozen_uses_executable(self) -> None:
        exe = r"C:\Program Files\NetOrchestrator\NetOrchestrator.exe"
        with mock.patch.object(sys, "frozen", True, create=True), mock.patch.object(sys, "executable", exe):
            args = build_autostart_create_args()
        self.assertEqual(args[args.index("/tr") + 1], f'"{exe}"')

    def test_create_args_dev_uses_pythonw_and_main(self) -> None:
        with mock.patch.object(sys, "frozen", False, create=True):
            args = build_autostart_create_args()
        target = args[args.index("/tr") + 1]
        self.assertIn("pythonw.exe", target)
        self.assertIn("main.py", target)

    def test_delete_args(self) -> None:
        self.assertEqual(
            build_autostart_delete_args(),
            ["schtasks", "/delete", "/tn", AUTOSTART_TASK_NAME, "/f"],
        )

    def test_query_args(self) -> None:
        self.assertEqual(
            build_autostart_query_args(),
            ["schtasks", "/query", "/tn", AUTOSTART_TASK_NAME],
        )

    def test_enable_autostart_success(self) -> None:
        done = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with mock.patch("core.settings.subprocess.run", return_value=done) as run_mock:
            ok, message = enable_autostart()
        self.assertTrue(ok)
        self.assertIn("включён", message.lower())
        run_mock.assert_called_once()
        call_args = run_mock.call_args
        self.assertEqual(call_args.args[0], build_autostart_create_args())
        self.assertEqual(call_args.kwargs["creationflags"], CREATE_NO_WINDOW)

    def test_enable_autostart_failure(self) -> None:
        done = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="Отказано в доступе")
        with mock.patch("core.settings.subprocess.run", return_value=done):
            ok, message = enable_autostart()
        self.assertFalse(ok)
        self.assertIn("Отказано в доступе", message)

    def test_disable_autostart_success(self) -> None:
        done = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with mock.patch("core.settings.subprocess.run", return_value=done) as run_mock:
            ok, message = disable_autostart()
        self.assertTrue(ok)
        self.assertEqual(run_mock.call_args.args[0], build_autostart_delete_args())

    def test_is_autostart_enabled(self) -> None:
        # Задача есть → True.
        with mock.patch("core.settings.subprocess.run", return_value=subprocess.CompletedProcess(args=[], returncode=0)):
            self.assertTrue(is_autostart_enabled())

    def test_is_autostart_enabled_task_missing(self) -> None:
        # FIX-2: код 1 с текстом «задача не найдена» → False (задачи нет).
        done = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="ERROR: The system cannot find the file specified."
        )
        with mock.patch("core.settings.subprocess.run", return_value=done):
            self.assertFalse(is_autostart_enabled())
        done_ru = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="Ошибка: Не удается найти указанный файл."
        )
        with mock.patch("core.settings.subprocess.run", return_value=done_ru):
            self.assertFalse(is_autostart_enabled())

    def test_is_autostart_enabled_system_error_returns_none(self) -> None:
        # FIX-2: код 1 без текста отсутствия (или другой код) → None:
        # состояние неизвестно, галочку сбрасывать нельзя.
        done = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="Отказано в доступе")
        with mock.patch("core.settings.subprocess.run", return_value=done):
            self.assertIsNone(is_autostart_enabled())
        with mock.patch("core.settings.subprocess.run", return_value=subprocess.CompletedProcess(args=[], returncode=2)):
            self.assertIsNone(is_autostart_enabled())

    def test_is_autostart_enabled_exception_returns_none(self) -> None:
        with mock.patch("core.settings.subprocess.run", side_effect=OSError("нет schtasks")):
            self.assertIsNone(is_autostart_enabled())


# ----------------------------------------------------------------------
# 4. Экспорт/импорт настроек и профилей
# ----------------------------------------------------------------------
class ExportImportTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_payload_structure(self) -> None:
        settings = Settings(fallback_url="vless://demo", block_quic=False)
        profiles = [{"id": "abc", "name": "YouTube", "domains": ["youtube.com"]}]
        payload = build_export_payload(settings, profiles)
        self.assertEqual(payload["version"], EXPORT_VERSION)
        self.assertEqual(payload["settings"]["fallback_url"], "vless://demo")
        self.assertFalse(payload["settings"]["block_quic"])
        self.assertEqual(payload["profiles"]["profiles"], profiles)

    def test_roundtrip_file(self) -> None:
        settings = Settings(fallback_url="socks5://127.0.0.1:1080", block_quic=False, minimize_to_tray=False)
        profiles = [
            {"id": "p1", "name": "YouTube", "processes": [], "domains": ["youtube.com"], "enabled": True},
            {"id": "p2", "name": "Discord", "processes": ["Discord.exe"], "domains": ["discord.com"], "enabled": False},
        ]
        path = self.root / "export.json"
        export_settings_file(path, settings, profiles)

        raw = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(raw["version"], 1)

        new_settings, new_profiles = import_settings_file(path)
        self.assertEqual(new_settings, settings)
        self.assertEqual(new_profiles, profiles)

    def test_parse_rejects_bad_version(self) -> None:
        with self.assertRaises(ValueError):
            parse_import_payload({"version": 999, "settings": {}, "profiles": {"profiles": []}})

    def test_parse_rejects_missing_settings(self) -> None:
        with self.assertRaises(ValueError):
            parse_import_payload({"version": 1, "profiles": {"profiles": []}})

    def test_parse_rejects_missing_profiles(self) -> None:
        with self.assertRaises(ValueError):
            parse_import_payload({"version": 1, "settings": {}})

    def test_parse_accepts_profiles_as_plain_list(self) -> None:
        settings, profiles = parse_import_payload(
            {"version": 1, "settings": {"block_quic": False}, "profiles": [{"id": "x", "name": "Test"}]}
        )
        self.assertFalse(settings.block_quic)
        self.assertEqual(profiles, [{"id": "x", "name": "Test"}])

    def test_parse_rejects_non_object(self) -> None:
        with self.assertRaises(ValueError):
            parse_import_payload([1, 2, 3])

    def test_import_restores_stores(self) -> None:
        # Полный цикл: экспорт из одного хранилища → импорт в другое.
        src_settings = SettingsStore(self.root / "src" / "settings.json")
        src_profiles = ProfileStore(self.root / "src" / "profiles.json")
        src_profiles.load()
        src_settings.save(fallback_url="vless://demo", block_quic=False)

        path = self.root / "export.json"
        export_settings_file(path, src_settings.value, [p.to_dict() for p in src_profiles.all()])

        dst_settings = SettingsStore(self.root / "dst" / "settings.json")
        dst_profiles = ProfileStore(self.root / "dst" / "profiles.json")
        new_settings, profile_items = import_settings_file(path)
        dst_settings.save(**new_settings.to_dict())
        dst_profiles.replace_all([Profile.from_dict(item) for item in profile_items])

        self.assertEqual(dst_settings.value.block_quic, False)
        self.assertEqual(dst_settings.value.fallback_url, "vless://demo")
        self.assertEqual(len(dst_profiles.all()), len(src_profiles.all()))
        self.assertEqual(
            [p.name for p in dst_profiles.all()],
            [p.name for p in src_profiles.all()],
        )


if __name__ == "__main__":
    unittest.main()
