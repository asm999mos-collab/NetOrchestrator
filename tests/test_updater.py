"""Апдейтер баз IP/доменов: бэкап ``.bak`` и откат при сбое."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import httpx

from core.settings import SettingsStore
from core.updater import (
    LIST_SOURCES,
    ListSource,
    Updater,
    normalize_domains,
    normalize_ipset,
)

GOOD_IPSET = "\n".join(f"10.0.{i}.0/24" for i in range(10)) + "\n"
GOOD_DOMAINS = "\n".join(f"site{i}.org" for i in range(10)) + "\n"


class _FakeClient:
    """Замена httpx.Client: отдаёт заготовленные ответы или бросает ошибку."""

    def __init__(self, responses: dict[str, object]) -> None:
        self._responses = responses
        self.requested: list[str] = []

    def __enter__(self) -> "_FakeClient":
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def get(self, url: str):
        self.requested.append(url)
        payload = self._responses.get(url)
        if isinstance(payload, Exception):
            raise payload
        if payload is None:
            raise httpx.ConnectError(f"нет ответа для {url}")

        response = mock.Mock()
        response.text = payload
        response.raise_for_status = mock.Mock()
        return response


class UpdaterTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.lists_dir = root / "lists"
        self.updater = Updater(self.lists_dir, self.settings)

        self.ipset_source = LIST_SOURCES[0]
        self.domain_source = next(s for s in LIST_SOURCES if s.kind == "domain")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _patch_client(self, responses: dict[str, object]) -> _FakeClient:
        client = _FakeClient(responses)
        patcher = mock.patch.object(Updater, "_client", lambda self: client)
        patcher.start()
        self.addCleanup(patcher.stop)
        return client

    # ------------------------------------------------------------------
    # Нормализация
    # ------------------------------------------------------------------
    def test_normalize_ipset_drops_junk(self) -> None:
        text = "# комментарий\n8.8.8.8\nне--ip\n1.1.1.0/24\n8.8.8.8\n\n"
        self.assertEqual(normalize_ipset(text), ["8.8.8.8", "1.1.1.0/24"])

    def test_normalize_domains_strips_v2fly_prefixes(self) -> None:
        text = "# comment\ndomain:telegram.org\nfull:t.me\n@@||bad@@\n  spaced.org  \n"
        self.assertEqual(normalize_domains(text), ["telegram.org", "t.me", "spaced.org"])

    def test_normalize_domains_drops_include_and_regexp(self) -> None:
        text = "include:other-list\nregexp:^ads-.*\ngood.org\n"
        self.assertEqual(normalize_domains(text), ["good.org"])

    # ------------------------------------------------------------------
    # Успешная загрузка
    # ------------------------------------------------------------------
    def test_successful_download_creates_files(self) -> None:
        self._patch_client({
            self.ipset_source.url: GOOD_IPSET,
            self.domain_source.url: GOOD_DOMAINS,
        })
        report = self.updater.update_all(force=True)

        self.assertIn(self.ipset_source.name, report.updated)
        self.assertIn(self.domain_source.name, report.updated)
        self.assertTrue(self.updater.target_path(self.ipset_source).is_file())
        self.assertTrue(self.updater.target_path(self.domain_source).is_file())

    def test_second_run_reports_unchanged(self) -> None:
        self._patch_client({
            self.ipset_source.url: GOOD_IPSET,
            self.domain_source.url: GOOD_DOMAINS,
        })
        self.updater.update_all(force=True)
        report = self.updater.update_all(force=True)

        self.assertIn(self.ipset_source.name, report.unchanged)
        self.assertNotIn(self.ipset_source.name, report.updated)

    def test_backup_is_created_before_overwrite(self) -> None:
        # Первый прокладывает «старую» версию файла.
        target = self.updater.target_path(self.ipset_source)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("192.168.0.0/16\n", encoding="utf-8")

        self._patch_client({self.ipset_source.url: GOOD_IPSET})
        self.updater.update_all(force=True)

        backup = target.with_suffix(target.suffix + ".bak")
        self.assertTrue(backup.is_file(), "перед перезаписью должен появиться .bak")
        self.assertEqual(backup.read_text(encoding="utf-8"), "192.168.0.0/16\n")
        self.assertNotEqual(target.read_text(encoding="utf-8"), "192.168.0.0/16\n")

    # ------------------------------------------------------------------
    # Откат на .bak
    # ------------------------------------------------------------------
    def test_network_error_rolls_back_to_bak(self) -> None:
        target = self.updater.target_path(self.ipset_source)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("192.168.0.0/16\n", encoding="utf-8")
        backup = target.with_suffix(target.suffix + ".bak")
        backup.write_text("192.168.0.0/16\n", encoding="utf-8")

        self._patch_client({self.ipset_source.url: httpx.ConnectError("нет сети")})
        report = self.updater.update_all(force=True)

        self.assertIn(self.ipset_source.name, report.rolled_back)
        self.assertIn(self.ipset_source.name, report.failed)
        self.assertEqual(target.read_text(encoding="utf-8"), "192.168.0.0/16\n")
        self.assertTrue(report.warnings, "ошибка должна стать предупреждением")

    def test_empty_response_rolls_back_to_bak(self) -> None:
        target = self.updater.target_path(self.ipset_source)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("192.168.0.0/16\n", encoding="utf-8")
        backup = target.with_suffix(target.suffix + ".bak")
        backup.write_text("192.168.0.0/16\n", encoding="utf-8")

        self._patch_client({self.ipset_source.url: "# пусто\n"})
        report = self.updater.update_all(force=True)

        self.assertIn(self.ipset_source.name, report.rolled_back)
        self.assertEqual(target.read_text(encoding="utf-8"), "192.168.0.0/16\n")

    def test_garbage_response_rolls_back(self) -> None:
        target = self.updater.target_path(self.ipset_source)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("172.16.0.0/12\n", encoding="utf-8")
        target.with_suffix(target.suffix + ".bak").write_text("172.16.0.0/12\n", encoding="utf-8")

        self._patch_client({self.ipset_source.url: "мусор\nи ещё мусор\n"})
        report = self.updater.update_all(force=True)

        self.assertIn(self.ipset_source.name, report.rolled_back)
        self.assertEqual(target.read_text(encoding="utf-8"), "172.16.0.0/12\n")

    def test_failure_without_backup_does_not_crash(self) -> None:
        self._patch_client({self.ipset_source.url: httpx.ConnectError("нет сети")})
        report = self.updater.update_all(force=True)

        self.assertIn(self.ipset_source.name, report.failed)
        self.assertNotIn(self.ipset_source.name, report.rolled_back)
        self.assertFalse(self.updater.target_path(self.ipset_source).exists())

    def test_error_never_propagates(self) -> None:
        self._patch_client({})
        try:
            report = self.updater.update_all(force=True)
        except Exception as exc:  # noqa: BLE001 - апдейтер не должен бросать
            self.fail(f"update_all выбросил исключение: {exc!r}")
        self.assertTrue(report.failed)

    # ------------------------------------------------------------------
    # Состояние и автособственно
    # ------------------------------------------------------------------
    def test_last_update_is_recorded(self) -> None:
        self._patch_client({self.ipset_source.url: GOOD_IPSET})
        self.updater.update_all(force=True)

        moment = self.updater.last_update()
        self.assertIsNotNone(moment)
        self.assertLess(abs((datetime.now(timezone.utc) - moment).total_seconds()), 60)

    def test_should_auto_update_respects_24h(self) -> None:
        # Ещё не обновлялись — пора.
        self.assertTrue(self.updater.should_auto_update())

        self.updater.state_path.parent.mkdir(parents=True, exist_ok=True)
        fresh = datetime.now(timezone.utc) - timedelta(hours=1)
        self.updater.state_path.write_text(
            json.dumps({"last_update": fresh.isoformat()}), encoding="utf-8"
        )
        self.assertFalse(self.updater.should_auto_update())

        old = datetime.now(timezone.utc) - timedelta(hours=25)
        self.updater.state_path.write_text(
            json.dumps({"last_update": old.isoformat()}), encoding="utf-8"
        )
        self.assertTrue(self.updater.should_auto_update())

    def test_should_auto_update_honours_boundary(self) -> None:
        self.updater.state_path.parent.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        # Ровно 23 часа — ещё рано.
        self.updater.state_path.write_text(
            json.dumps({"last_update": (now - timedelta(hours=23)).isoformat()}), encoding="utf-8"
        )
        self.assertFalse(self.updater.should_auto_update(now=now))
        # Ровно 24 часа — пора.
        self.updater.state_path.write_text(
            json.dumps({"last_update": (now - timedelta(hours=24)).isoformat()}), encoding="utf-8"
        )
        self.assertTrue(self.updater.should_auto_update(now=now))

    def test_auto_update_disabled_by_setting(self) -> None:
        self.settings.save(lists_auto_update=False)
        self.assertFalse(self.updater.should_auto_update())

    def test_update_all_skips_when_not_due(self) -> None:
        # Свежая отметка — следующий запуск ещё не наступил.
        self.updater.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.updater.state_path.write_text(
            json.dumps({"last_update": datetime.now(timezone.utc).isoformat()}), encoding="utf-8"
        )
        client = self._patch_client({self.ipset_source.url: GOOD_IPSET})
        report = self.updater.update_all(force=False)
        self.assertEqual(report.updated, [])
        self.assertEqual(client.requested, [], "без force и без срока запросов быть не должно")

    # ------------------------------------------------------------------
    # Зеркало и прокси
    # ------------------------------------------------------------------
    def test_github_mirror_is_applied(self) -> None:
        self.settings.save(github_mirror="https://mirror.example/raw/")
        resolved = self.updater._resolve_url(self.ipset_source.url)
        self.assertTrue(resolved.startswith("https://mirror.example/raw/"))
        self.assertNotIn("raw.githubusercontent.com", resolved)

    def test_no_mirror_keeps_original_url(self) -> None:
        self.assertEqual(self.updater._resolve_url(self.ipset_source.url), self.ipset_source.url)

    def test_updater_proxy_passed_to_client(self) -> None:
        self.settings.save(updater_proxy="socks5://127.0.0.1:10808")
        with mock.patch("core.updater.httpx.Client") as client_cls:
            self.updater._client()
        self.assertEqual(client_cls.call_args.kwargs.get("proxy"), "socks5://127.0.0.1:10808")

    # ------------------------------------------------------------------
    # Что отдаётся движкам
    # ------------------------------------------------------------------
    def test_route_lists_and_ipset_args(self) -> None:
        self._patch_client({
            self.ipset_source.url: GOOD_IPSET,
            self.domain_source.url: GOOD_DOMAINS,
        })
        self.updater.update_all(force=True)

        lists = self.updater.route_lists()
        self.assertFalse(lists.is_empty())
        self.assertTrue(lists.ipset_files)
        self.assertIn(self.domain_source.name, lists.domains)

        args = self.updater.ipset_args()
        self.assertTrue(args)
        for arg in args:
            self.assertTrue(arg.startswith("--ipset="))
            self.assertTrue(Path(arg.split("=", 1)[1]).is_file())

    def test_route_lists_ignores_backups(self) -> None:
        ipset_dir = self.lists_dir / "ipset"
        ipset_dir.mkdir(parents=True, exist_ok=True)
        (ipset_dir / "ru-bypass.cidr").write_text("10.0.0.0/8\n", encoding="utf-8")
        (ipset_dir / "ru-bypass.cidr.bak").write_text("10.0.0.0/8\n", encoding="utf-8")

        lists = self.updater.route_lists()
        self.assertEqual(len(lists.ipset_files), 1)
        self.assertFalse(lists.ipset_files[0].name.endswith(".bak"))

    def test_custom_sources_are_supported(self) -> None:
        source = ListSource(name="custom", kind="ipset", url="https://example.invalid/x.txt")
        updater = Updater(self.lists_dir, self.settings, sources=(source,))
        self._patch_client({source.url: GOOD_IPSET})
        report = updater.update_all(force=True)
        self.assertIn("custom", report.updated)


if __name__ == "__main__":
    unittest.main()