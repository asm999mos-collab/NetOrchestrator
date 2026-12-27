"""Тест единственного экземпляра и восстановления прокси из бэкапа."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from PySide6.QtCore import QSharedMemory
from PySide6.QtWidgets import QApplication, QMessageBox

import main as app_main
import core.cleaner as cleaner_module
from core.cleaner import Cleaner


class SingleInstanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_second_instance_is_blocked(self) -> None:
        guard = QSharedMemory(app_main.SINGLE_INSTANCE_KEY)
        self.assertTrue(guard.create(1), "первый экземпляр должен захватить ключ")

        with mock.patch.object(QMessageBox, "warning", return_value=None) as warning:
            self.assertFalse(app_main.acquire_single_instance(self.app))
        self.assertTrue(warning.called, "пользователю должно быть показано предупреждение")

        guard.detach()

    def test_first_instance_acquires_key(self) -> None:
        with mock.patch.object(QMessageBox, "warning", return_value=None):
            self.assertTrue(app_main.acquire_single_instance(self.app))


class SingleInstanceOrderTest(unittest.TestCase):
    """Захват единственного экземпляра должен идти **после** проверки UAC.

    Иначе неэлевированная копия успевает занять QSharedMemory, а её
    элевированный «брат» (перезапуск от администратора) видит ключ занятым
    и отказывается стартовать — приложение просто не открывается.
    """

    def test_main_acquires_guard_after_admin_check(self) -> None:
        import inspect

        import main as app_main

        source = inspect.getsource(app_main.main)
        admin_pos = source.index("relaunch_as_admin()")
        guard_pos = source.index("acquire_single_instance(app)")
        self.assertLess(
            admin_pos,
            guard_pos,
            "acquire_single_instance() должен вызываться после relaunch_as_admin()",
        )

    def test_guard_is_acquired_before_cleaner_start(self) -> None:
        import inspect

        import main as app_main

        source = inspect.getsource(app_main.main)
        guard_pos = source.index("acquire_single_instance(app)")
        cleaner_pos = source.index("cleaner.start()")
        self.assertLess(
            guard_pos,
            cleaner_pos,
            "вторая копия не должна успеть убить движки первого окна",
        )

    def test_relaunch_as_admin_is_noop_when_admin(self) -> None:
        with mock.patch.object(app_main, "is_admin", return_value=True):
            self.assertFalse(app_main.relaunch_as_admin())

    def test_relaunch_as_admin_declined(self) -> None:
        from PySide6.QtWidgets import QMessageBox

        with mock.patch.object(app_main, "is_admin", return_value=False), \
             mock.patch.object(QMessageBox, "question", return_value=QMessageBox.No):
            self.assertFalse(app_main.relaunch_as_admin())

    def test_relaunch_as_admin_requests_uac(self) -> None:
        from PySide6.QtWidgets import QMessageBox

        with mock.patch.object(app_main, "is_admin", return_value=False), \
             mock.patch.object(QMessageBox, "question", return_value=QMessageBox.Yes), \
             mock.patch.object(app_main.ctypes, "windll") as windll:
            self.assertTrue(app_main.relaunch_as_admin())

        windll.shell32.ShellExecuteW.assert_called_once()
        self.assertEqual(windll.shell32.ShellExecuteW.call_args[0][1], "runas")


class _FakeKey:
    def __init__(self, store: dict) -> None:
        self._store = store

    def __enter__(self) -> "_FakeKey":
        return self

    def __exit__(self, *exc) -> bool:
        return False


class _FakeWinreg:
    """In-memory замена winreg, чтобы тесты не трогали реестр Windows."""

    HKEY_CURRENT_USER = 1
    REG_DWORD = 4
    REG_SZ = 1
    KEY_READ = 0x20019
    KEY_SET_VALUE = 0x20006

    def __init__(self, values: dict | None = None) -> None:
        self.values = dict(values or {})

    def OpenKey(self, root, path, reserved=0, access=0) -> _FakeKey:  # noqa: N802
        return _FakeKey(self.values)

    def SetValueEx(self, key, name, reserved, type_, value) -> None:  # noqa: N802
        key._store[name] = value

    def QueryValueEx(self, key, name):  # noqa: N802
        if name not in key._store:
            raise OSError("значение отсутствует")
        return key._store[name], self.REG_DWORD


class ProxyBackupTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.backup = Path(self._tmp.name) / "proxy_backup.json"
        self.registry = _FakeWinreg({"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": ""})
        self._patcher = mock.patch.object(cleaner_module, "winreg", self.registry)
        self._patcher.start()
        self._broadcast = mock.patch.object(Cleaner, "_broadcast_settings_change", lambda self: None)
        self._broadcast.start()
        self.cleaner = Cleaner(backup_path=self.backup)

    def tearDown(self) -> None:
        self._broadcast.stop()
        self._patcher.stop()
        self._tmp.cleanup()

    def test_enable_saves_backup_and_reset_restores(self) -> None:
        self.assertTrue(self.cleaner.enable_proxy())
        self.assertEqual(self.registry.values["ProxyEnable"], 1)
        self.assertEqual(self.registry.values["ProxyServer"], "127.0.0.1:10808")

        backup = json.loads(self.backup.read_text(encoding="utf-8"))
        self.assertEqual(backup["ProxyEnable"], 0)

        self.assertTrue(self.cleaner.reset_proxy())
        self.assertEqual(self.registry.values["ProxyEnable"], 0)
        self.assertEqual(self.registry.values["ProxyServer"], "")
        self.assertFalse(self.backup.exists(), "бэкап удаляется после восстановления")

    def test_reset_without_backup_disables_proxy(self) -> None:
        self.registry.values.update({"ProxyEnable": 1, "ProxyServer": "127.0.0.1:10808"})
        self.assertTrue(self.cleaner.recover_proxy_after_crash())
        self.assertEqual(self.registry.values["ProxyEnable"], 0)

    def test_recover_ignores_foreign_proxy(self) -> None:
        self.registry.values.update({"ProxyEnable": 1, "ProxyServer": "proxy.company.local:3128"})
        self.assertFalse(self.cleaner.recover_proxy_after_crash())
        self.assertEqual(self.registry.values["ProxyEnable"], 1)

    def test_recover_restores_from_backup(self) -> None:
        self.backup.write_text(
            json.dumps({"ProxyEnable": 1, "ProxyServer": "10.0.0.2:8080", "ProxyOverride": "<local>"}),
            encoding="utf-8",
        )
        self.registry.values.update({"ProxyEnable": 1, "ProxyServer": "127.0.0.1:10808"})

        self.assertTrue(self.cleaner.recover_proxy_after_crash())
        self.assertEqual(self.registry.values["ProxyServer"], "10.0.0.2:8080")
        self.assertEqual(self.registry.values["ProxyEnable"], 1)


if __name__ == "__main__":
    unittest.main()
