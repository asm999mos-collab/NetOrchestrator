"""Регрессия на баг с аргументами ciadpi.exe.

В ByeDPI флаг ``-s`` означает ``--split`` (позиция разрыва пакетов), а не
«socks-сервер». Исходный код передавал ``-s 127.0.0.1``, из-за чего ciadpi
падал на разборе аргументов. Здесь проверяется, что:

* все флаги пресетов входят в **белый список** реальных флагов
  ``ciadpi.exe --help`` (сверено с бинарником bin/ciadpi.exe);
* в пресетах нет ни ``-s`` как «адреса», ни ``--dpi-desync`` (синтаксис zapret);
* базовые аргументы — ``-i 127.0.0.1``;
* собранная команда содержит ``-i 127.0.0.1 -p <порт>`` и не содержит ``-s``.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.process_manager import ProcessManager
from core.profiles import (
    BYEDPI_BASE_ARGS,
    BYEDPI_PRESETS,
    ENGINE_BYEDPI,
    ProfileStore,
)
from core.settings import SettingsStore

#: Белый список реальных флагов ciadpi.exe (вывод ``ciadpi.exe --help``).
#: Короткие и длинные формы — как в справке бинарника.
CIADPI_FLAGS: frozenset[str] = frozenset({
    "-i", "--ip",
    "-p", "--port",
    "-c", "--max-conn",
    "-N", "--no-domain",
    "-U", "--no-udp",
    "-I", "--conn-ip",
    "-b", "--buf-size",
    "-x", "--debug",
    "-g", "--def-ttl",
    "-A", "--auto",
    "-L", "--auto-mode",
    "-u", "--cache-ttl",
    "-y", "--cache-dump",
    "-T", "--timeout",
    "-K", "--proto",
    "-H", "--hosts",
    "-j", "--ipset",
    "-V", "--pf",
    "-R", "--round",
    "-s", "--split",
    "-d", "--disorder",
    "-o", "--oob",
    "-q", "--disoob",
    "-f", "--fake",
    "-n", "--fake-sni",
    "-t", "--ttl",
    "-O", "--fake-offset",
    "-l", "--fake-data",
    "-Q", "--fake-tls-mod",
    "-e", "--oob-data",
    "-M", "--mod-http",
    "-r", "--tlsrec",
    "-m", "--tlsminor",
    "-a", "--udp-fake",
})

#: Флаги, которых в ciadpi.exe быть не должно ни при каких условиях
#: (синтаксис zapret или несуществующие токены).
FORBIDDEN_FLAGS = ("--dns", "--dpi-desync", "--dpi-desync-ttl", "--hostlist")

#: Компактная слитная запись аргументов ciadpi.exe (проверена живьём на
#: bin/ciadpi.exe): значение приписано к флагу без пробела, например
#: ``-o1`` (= ``-o 1``), ``-s1``, ``-r1+s``, ``-r-5+se``. Бинарник
#: принимает такую форму наравне с раздельной.
COMPACT_ARG_RE = re.compile(r"^-([A-Za-z])(\S+)$")


def _flag_is_known(arg: str) -> bool:
    """Флаг существует в ciadpi.exe: либо точное совпадение со справкой,
    либо компактная слитная форма ``-<флаг><значение>``."""
    if arg in CIADPI_FLAGS:
        return True
    match = COMPACT_ARG_RE.match(arg)
    return bool(match) and f"-{match.group(1)}" in CIADPI_FLAGS


class ByedpiPresetSyntaxTest(unittest.TestCase):
    def test_presets_are_not_empty(self) -> None:
        self.assertTrue(BYEDPI_PRESETS, "пресеты ByeDPI должны быть определены")

    def test_preset_flags_are_in_ciadpi_whitelist(self) -> None:
        # Каждый флаг пресета должен существовать в реальном ciadpi.exe
        # (раздельная или компактная слитная форма: -o1, -s1, -r1+s, -r-5+se).
        for name, args in BYEDPI_PRESETS:
            for arg in args:
                if arg.startswith("-"):
                    self.assertTrue(
                        _flag_is_known(arg),
                        f"пресет {name}: флаг {arg!r} отсутствует в ciadpi.exe --help",
                    )

    def test_no_forbidden_flags_in_presets(self) -> None:
        for name, args in BYEDPI_PRESETS:
            for arg in args:
                self.assertNotIn(
                    arg,
                    FORBIDDEN_FLAGS,
                    f"пресет {name}: флаг {arg!r} не существует в ciadpi.exe",
                )

    def test_preset_values_are_plain_positions(self) -> None:
        # Значения pos_t в раздельной записи — позиции разрыва: только
        # неотрицательные целые. Компактная слитная запись (-o1, -r1+s,
        # -r-5+se) значением отдельным аргументом не является — бинарник
        # её принимает, проверяется в test_preset_flags_are_in_ciadpi_whitelist.
        for name, args in BYEDPI_PRESETS:
            for i in range(0, len(args) - 1):
                if args[i].startswith("-") and not args[i + 1].startswith("-"):
                    self.assertRegex(
                        args[i + 1],
                        r"^\d+$",
                        f"пресет {name}: значение {args[i + 1]!r} после {args[i]!r} "
                        "не является позицией ciadpi.exe",
                    )

    def test_presets_use_real_ciadpi_syntax(self) -> None:
        expected = {
            "byedpi-youtube-mobile": ("-o1", "-s1", "-r1+s", "-r-5+se"),
            "byedpi-split": ("--split", "1"),
            "byedpi-disorder": ("--disorder", "1"),
            "byedpi-fake-ttl": ("--fake", "1", "--ttl", "1"),
            "byedpi-oob": ("--oob", "1"),
            "byedpi-tlsrec": ("--tlsrec", "1"),
        }
        actual = {name: tuple(args) for name, args in BYEDPI_PRESETS}
        self.assertEqual(actual, expected)

    def test_base_args_use_ip_flag(self) -> None:
        self.assertEqual(tuple(BYEDPI_BASE_ARGS), ("-i", "127.0.0.1"))
        self.assertNotIn("-s", BYEDPI_BASE_ARGS)


class ByedpiCommandTest(unittest.TestCase):
    """Команда, которую ProcessManager реально отдаёт на запуск."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.configs = root / "configs"
        self.settings = SettingsStore(self.configs / "settings.json")
        self.settings.load()
        self.manager = ProcessManager(root / "bin", root / "hostlists", self.configs, self.settings)

        self.store = ProfileStore(self.configs / "profiles.json")
        self.store.load()
        self.manager.bind_profile_store(self.store)

        self.profile = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(self.profile.id, active_engine=ENGINE_BYEDPI, local_port=10811)
        self.store.set_enabled(self.profile.id, True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _command_for(self, preset_args) -> list[str]:
        self.store.update(self.profile.id, strategy_args=list(preset_args))
        profile = self.store.get(self.profile.id)
        with mock.patch.object(ProcessManager, "_spawn", return_value=mock.Mock()) as spawn:
            self.manager._start_byedpi([profile])
            return spawn.call_args[0][0]

    def test_command_has_ip_and_port_no_s(self) -> None:
        command = self._command_for(BYEDPI_PRESETS[0][1])

        self.assertIn("-i", command)
        self.assertEqual(command[command.index("-i") + 1], "127.0.0.1")
        self.assertIn("-p", command)
        self.assertEqual(command[command.index("-p") + 1], "10811")
        self.assertNotIn("-s", command)
        self.assertNotIn("--dns", command)

    def test_no_preset_leaks_forbidden_flag(self) -> None:
        for name, args in BYEDPI_PRESETS:
            command = self._command_for(args)
            for forbidden in FORBIDDEN_FLAGS:
                self.assertNotIn(forbidden, command, f"пресет {name}: в команде появился {forbidden}")

    def test_all_preset_flags_exist_in_ciadpi(self) -> None:
        # Команда каждого пресета целиком — только из белого списка флагов
        # (с учётом компактной слитной записи -o1/-s1/-r1+s/-r-5+se).
        for name, args in BYEDPI_PRESETS:
            command = self._command_for(args)
            for arg in command[1:]:
                if arg.startswith("-"):
                    self.assertTrue(
                        _flag_is_known(arg),
                        f"пресет {name}: в команде ciadpi.exe появился неизвестный флаг {arg!r}",
                    )

    def test_strategy_args_follow_base_args(self) -> None:
        command = self._command_for(("--tlsrec", "1"))
        self.assertEqual(command[1:3], ["-i", "127.0.0.1"])
        self.assertEqual(command[-2:], ["--tlsrec", "1"])


if __name__ == "__main__":
    unittest.main()
