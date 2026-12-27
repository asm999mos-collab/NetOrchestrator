"""Тест frozen-совместимого BASE_DIR в main.py.

В PyInstaller-сборке ``__file__`` указывает на временный _MEIPASS, поэтому
BASE_DIR обязан считаться от ``sys.executable`` при ``sys.frozen == True``.
"""

from __future__ import annotations

import importlib
import sys
import tempfile
import unittest
from pathlib import Path


class FrozenBaseDirTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_frozen = getattr(sys, "frozen", None)
        self._old_executable = sys.executable

    def tearDown(self) -> None:
        # Восстанавливаем окружение и перезагружаем main с обычным путём.
        if self._old_frozen is None:
            sys.__dict__.pop("frozen", None)
        else:
            sys.frozen = self._old_frozen
        sys.executable = self._old_executable
        importlib.reload(sys.modules["main"])
        self._tmp.cleanup()

    def test_frozen_uses_executable_parent(self) -> None:
        fake_exe = Path(self._tmp.name) / "NetOrchestrator.exe"
        fake_exe.write_bytes(b"MZ")

        sys.frozen = True
        sys.executable = str(fake_exe)
        import main

        mod = importlib.reload(main)
        self.assertEqual(mod.BASE_DIR, Path(self._tmp.name).resolve())
        self.assertEqual(mod.BIN_DIR, Path(self._tmp.name).resolve() / "bin")

    def test_not_frozen_uses_file_parent(self) -> None:
        sys.__dict__.pop("frozen", None)
        import main

        mod = importlib.reload(main)
        self.assertEqual(mod.BASE_DIR, Path(main.__file__).resolve().parent)


if __name__ == "__main__":
    unittest.main()
