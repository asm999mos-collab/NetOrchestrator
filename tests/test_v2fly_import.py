"""Этап 4Б-1: база сервисов v2fly — индекс, include:, алиасы, кэш.

Проверяются:
* рекурсивное раскрытие ``include:`` (включая лимит глубины);
* защита от зацикливания ``include:``;
* очистка тегов ``@ads``/``@cn`` и префиксов ``full:``/``domain:``;
* работа синонимов (:data:`V2FLY_ALIASES`);
* фолбэк на кэш при недоступности GitHub;
* кэширование индекса в ``configs/v2fly_index.json``;
* дымовой тест диалога добавления (оффскрин-режим, без сети).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx

from core import updater as updater_mod
from core.updater import (
    POPULAR_V2FLY_SERVICES,
    V2FLY_ALIASES,
    V2FLY_RAW_BASE,
    fetch_v2fly_index,
    fetch_v2fly_service_domains,
    read_v2fly_index_cache,
    resolve_v2fly_service_name,
)


class _FakeResponse:
    def __init__(self, text: str = "", json_data=None) -> None:
        self.text = text
        self._json = json_data

    def raise_for_status(self) -> None:
        pass

    def json(self):
        if self._json is None:
            raise ValueError("в ответе нет JSON")
        return self._json


class _FakeClient:
    """Замена httpx.Client: отдаёт заготовленные ответы или бросает ошибку."""

    def __init__(self, responses: dict) -> None:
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
        if isinstance(payload, tuple) and payload and payload[0] == "json":
            return _FakeResponse(json_data=payload[1])
        return _FakeResponse(text=payload)


class _V2flyTestCase(unittest.TestCase):
    """Общая обвязка: временный кэш индекса и мок httpx.Client."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        # Кэш индекса — во временный каталог, чтобы тесты не трогали configs/.
        patcher = mock.patch.object(
            updater_mod, "V2FLY_INDEX_FILE", root / "configs" / "v2fly_index.json"
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def _patch_client(self, responses: dict) -> _FakeClient:
        client = _FakeClient(responses)
        patcher = mock.patch.object(updater_mod.httpx, "Client", lambda *a, **k: client)
        patcher.start()
        self.addCleanup(patcher.stop)
        return client


# ----------------------------------------------------------------------
# 1. Рекурсивное раскрытие include:
# ----------------------------------------------------------------------
class IncludeExpansionTest(_V2flyTestCase):
    def test_include_is_expanded_recursively(self) -> None:
        client = self._patch_client({
            f"{V2FLY_RAW_BASE}/myservice": "include:subservice\nmain.org\n",
            f"{V2FLY_RAW_BASE}/subservice": "full:deep.org @ads\nsub.org\n",
        })
        domains = fetch_v2fly_service_domains("myservice")

        self.assertEqual(domains, ["deep.org", "main.org", "sub.org"])
        self.assertEqual(
            sorted(client.requested),
            sorted([f"{V2FLY_RAW_BASE}/myservice", f"{V2FLY_RAW_BASE}/subservice"]),
        )

    def test_include_depth_is_limited_to_three_levels(self) -> None:
        # svc -> l1 -> l2 -> l3 -> l4: l4 (4-й уровень) загружаться не должен.
        responses = {
            f"{V2FLY_RAW_BASE}/svc": "include:l1\nsvc.org\n",
            f"{V2FLY_RAW_BASE}/l1": "include:l2\nl1.org\n",
            f"{V2FLY_RAW_BASE}/l2": "include:l3\nl2.org\n",
            f"{V2FLY_RAW_BASE}/l3": "include:l4\nl3.org\n",
            f"{V2FLY_RAW_BASE}/l4": "l4.org\n",
        }
        client = self._patch_client(responses)
        domains = fetch_v2fly_service_domains("svc")

        self.assertIn("l3.org", domains)
        self.assertNotIn("l4.org", domains, "4-й уровень include: раскрываться не должен")
        self.assertNotIn(f"{V2FLY_RAW_BASE}/l4", client.requested)

    def test_network_error_returns_empty_list(self) -> None:
        self._patch_client({})  # любой запрос -> ConnectError
        self.assertEqual(fetch_v2fly_service_domains("nope"), [])


# ----------------------------------------------------------------------
# 2. Защита от зацикливания include:
# ----------------------------------------------------------------------
class IncludeCycleTest(_V2flyTestCase):
    def test_mutual_cycle_terminates(self) -> None:
        # a -> b -> a: каждый сервис скачивается ровно один раз.
        client = self._patch_client({
            f"{V2FLY_RAW_BASE}/a": "include:b\na.org\n",
            f"{V2FLY_RAW_BASE}/b": "include:a\nb.org\n",
        })
        domains = fetch_v2fly_service_domains("a")

        self.assertEqual(domains, ["a.org", "b.org"])
        self.assertEqual(client.requested.count(f"{V2FLY_RAW_BASE}/a"), 1)
        self.assertEqual(client.requested.count(f"{V2FLY_RAW_BASE}/b"), 1)

    def test_self_cycle_terminates(self) -> None:
        client = self._patch_client({
            f"{V2FLY_RAW_BASE}/loop": "include:loop\nloop.org\n",
        })
        domains = fetch_v2fly_service_domains("loop")

        self.assertEqual(domains, ["loop.org"])
        self.assertEqual(client.requested.count(f"{V2FLY_RAW_BASE}/loop"), 1)

    def test_shared_visited_set_prevents_double_fetch(self) -> None:
        # Явный _visited: повторный вызов того же сервиса не ходит в сеть.
        client = self._patch_client({
            f"{V2FLY_RAW_BASE}/shared": "shared.org\n",
        })
        visited: set[str] = set()
        first = fetch_v2fly_service_domains("shared", _visited=visited)
        second = fetch_v2fly_service_domains("shared", _visited=visited)

        self.assertEqual(first, ["shared.org"])
        self.assertEqual(second, [])
        self.assertEqual(len(client.requested), 1)


# ----------------------------------------------------------------------
# 3. Очистка тегов и префиксов
# ----------------------------------------------------------------------
class DomainCleaningTest(_V2flyTestCase):
    def test_tags_prefixes_and_comments_are_stripped(self) -> None:
        text = (
            "# комментарий\n"
            "full:cdn.example.org @ads\n"
            "domain:api.example.org @cn\n"
            "example.org @important\n"
            "plain.org  # встроенный комментарий\n"
            "regexp:^ads-.*\n"
            "keyword:banner\n"
            "+.plus.example.org\n"
            "dup.org\ndup.org\n"
        )
        self._patch_client({f"{V2FLY_RAW_BASE}/clean": text})
        domains = fetch_v2fly_service_domains("clean")

        self.assertEqual(
            domains,
            [
                "api.example.org",
                "cdn.example.org",
                "dup.org",
                "example.org",
                "plain.org",
                "plus.example.org",
            ],
        )
        for domain in domains:
            self.assertFalse(domain.startswith("@"))
            self.assertFalse(domain.startswith(("full:", "domain:")))
            self.assertNotIn(" ", domain)

    def test_result_is_unique_and_sorted(self) -> None:
        text = "z.org\na.org\nz.org\nfull:m.org\n"
        self._patch_client({f"{V2FLY_RAW_BASE}/sortme": text})
        domains = fetch_v2fly_service_domains("sortme")

        self.assertEqual(domains, sorted(set(domains)))
        self.assertEqual(domains, ["a.org", "m.org", "z.org"])


# ----------------------------------------------------------------------
# 3Б. FIX-1: исключающие правила v2fly (ведущий «-») отбрасываются
# ----------------------------------------------------------------------
class ExclusionRuleTest(_V2flyTestCase):
    def test_exclusion_rules_are_dropped(self) -> None:
        # Строки с ведущим «-» — исключающие правила v2fly. Их нельзя
        # превращать во включения (срезав «-»): отбрасываем целиком.
        text = (
            "-ads.example.com\n"
            "-domain:tracker.example.com\n"
            "-.wildcard.example.com\n"
            "keep.example.com\n"
        )
        self._patch_client({f"{V2FLY_RAW_BASE}/excl": text})
        domains = fetch_v2fly_service_domains("excl")

        self.assertEqual(domains, ["keep.example.com"])

    def test_exclusion_inside_include_is_dropped_too(self) -> None:
        # Исключения в раскрытом include: также не попадают в результат.
        self._patch_client({
            f"{V2FLY_RAW_BASE}/wrap": "include:sub\nwrap.org\n",
            f"{V2FLY_RAW_BASE}/sub": "-sub-ads.org\nsub.org\n",
        })
        domains = fetch_v2fly_service_domains("wrap")

        self.assertEqual(domains, ["sub.org", "wrap.org"])

    def test_single_client_instance_for_whole_walk(self) -> None:
        # FIX-1: на весь рекурсивный обход создаётся один httpx.Client.
        responses = {
            f"{V2FLY_RAW_BASE}/a": "include:b\na.org\n",
            f"{V2FLY_RAW_BASE}/b": "b.org\n",
        }
        created: list[_FakeClient] = []

        def factory(*args, **kwargs):
            client = _FakeClient(responses)
            created.append(client)
            return client

        with mock.patch.object(updater_mod.httpx, "Client", factory):
            domains = fetch_v2fly_service_domains("a")

        self.assertEqual(domains, ["a.org", "b.org"])
        self.assertEqual(len(created), 1, "клиент должен переиспользоваться на весь обход")


# ----------------------------------------------------------------------
# 4. Синонимы
# ----------------------------------------------------------------------
class AliasTest(_V2flyTestCase):
    def test_alias_dictionary_is_complete(self) -> None:
        self.assertEqual(V2FLY_ALIASES["gemini"], "google-gemini")
        self.assertEqual(V2FLY_ALIASES["chatgpt"], "openai")
        self.assertEqual(V2FLY_ALIASES["claude"], "anthropic")
        self.assertEqual(V2FLY_ALIASES["insta"], "instagram")
        self.assertEqual(V2FLY_ALIASES["x"], "twitter")

    def test_resolve_service_name(self) -> None:
        self.assertEqual(resolve_v2fly_service_name("ChatGPT"), "openai")
        self.assertEqual(resolve_v2fly_service_name(" X "), "twitter")
        self.assertEqual(resolve_v2fly_service_name("netflix"), "netflix")

    def test_alias_requests_canonical_service(self) -> None:
        client = self._patch_client({
            f"{V2FLY_RAW_BASE}/openai": "openai.com\nchat.openai.com\n",
        })
        domains = fetch_v2fly_service_domains("chatgpt")

        self.assertEqual(domains, ["chat.openai.com", "openai.com"])
        self.assertEqual(client.requested, [f"{V2FLY_RAW_BASE}/openai"])

    def test_include_resolves_alias(self) -> None:
        # include:chatgpt внутри чужого списка должен раскрыться в openai.
        client = self._patch_client({
            f"{V2FLY_RAW_BASE}/wrapper": "include:chatgpt\nwrapper.org\n",
            f"{V2FLY_RAW_BASE}/openai": "openai.com\n",
        })
        domains = fetch_v2fly_service_domains("wrapper")

        self.assertEqual(domains, ["openai.com", "wrapper.org"])
        self.assertIn(f"{V2FLY_RAW_BASE}/openai", client.requested)


# ----------------------------------------------------------------------
# 5. Индекс: загрузка, кэш, фолбэк
# ----------------------------------------------------------------------
class V2flyIndexTest(_V2flyTestCase):
    def test_index_extracts_data_names_and_merges_popular(self) -> None:
        tree = {
            "tree": [
                {"path": "data/netflix"},
                {"path": "data/youtube"},
                {"path": "data/spotify"},
                {"path": "README.md"},
                {"path": "data/sub/dir"},
                {"path": "data/"},
            ]
        }
        client = self._patch_client({updater_mod.V2FLY_TREE_URL: ("json", tree)})
        names = fetch_v2fly_index()

        self.assertIn("netflix", names)
        self.assertIn("youtube", names)
        self.assertNotIn("README.md", names)
        self.assertNotIn("sub/dir", names)
        for popular in POPULAR_V2FLY_SERVICES:
            self.assertIn(popular, names, "популярные сервисы обязаны входить в индекс")
        self.assertEqual(names, sorted(set(names)))
        self.assertEqual(client.requested, [updater_mod.V2FLY_TREE_URL])

    def test_index_is_cached_to_file(self) -> None:
        tree = {"tree": [{"path": "data/netflix"}]}
        self._patch_client({updater_mod.V2FLY_TREE_URL: ("json", tree)})
        fetch_v2fly_index()

        cache_path = updater_mod.V2FLY_INDEX_FILE
        self.assertTrue(cache_path.is_file(), "индекс должен кэшироваться в configs/v2fly_index.json")
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        self.assertIn("netflix", cached)
        self.assertEqual(read_v2fly_index_cache(), cached)

    def test_network_error_falls_back_to_cache(self) -> None:
        cache_path = updater_mod.V2FLY_INDEX_FILE
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(
            json.dumps(["cached-svc", "youtube"]), encoding="utf-8"
        )
        self._patch_client({})  # GitHub недоступен

        names = fetch_v2fly_index()
        self.assertEqual(names, ["cached-svc", "youtube"])

    def test_network_error_without_cache_returns_popular(self) -> None:
        self._patch_client({})  # GitHub недоступен, кэша нет

        names = fetch_v2fly_index()
        self.assertEqual(names, list(POPULAR_V2FLY_SERVICES))

    def test_broken_cache_is_ignored(self) -> None:
        cache_path = updater_mod.V2FLY_INDEX_FILE
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text("{не json", encoding="utf-8")
        self._patch_client({})

        self.assertEqual(fetch_v2fly_index(), list(POPULAR_V2FLY_SERVICES))

    def test_proxy_is_passed_to_client(self) -> None:
        with mock.patch.object(updater_mod.httpx, "Client") as client_cls:
            client_cls.return_value.__enter__.return_value.json.return_value = {"tree": []}
            fetch_v2fly_index("socks5://127.0.0.1:10808")

        self.assertEqual(
            client_cls.call_args.kwargs.get("proxy"), "socks5://127.0.0.1:10808"
        )


# ----------------------------------------------------------------------
# 6. Дымовой тест диалога добавления (оффскрин, без сети)
# ----------------------------------------------------------------------
class AddAppDialogV2flyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        cls._app = QApplication.instance() or QApplication([])

    def _drain(self, timeout_ms: int = 10_000) -> None:
        """Ждёт фоновые задачи QThreadPool и доставляет queued-сигналы."""
        from PySide6.QtCore import QThreadPool

        QThreadPool.globalInstance().waitForDone(timeout_ms)
        for _ in range(5):
            self._app.processEvents()

    def test_dialog_populates_combo_and_fills_domains(self) -> None:
        from ui.widgets import AddAppDialog

        with mock.patch("ui.widgets.fetch_v2fly_index", return_value=["netflix", "youtube", "spotify"]), \
             mock.patch("ui.widgets.fetch_v2fly_service_domains", return_value=["netflix.com", "nflxvideo.net"]) as fetch_mock, \
             mock.patch("ui.widgets.read_v2fly_index_cache", return_value=[]):
            dialog = AddAppDialog()
            self._drain()

            # Полный индекс из фона попал в комбо.
            items = [dialog._v2fly_combo.itemText(i) for i in range(dialog._v2fly_combo.count())]
            self.assertIn("netflix", items)
            self.assertIn("youtube", items)

            # Кнопка «Подтянуть домены» заполняет поля и статус.
            dialog._v2fly_combo.setEditText("netflix")
            dialog._v2fly_fetch_btn.click()
            self._drain()

            fetch_mock.assert_called_once_with("netflix", None)
            self.assertEqual(dialog.domains, ["netflix.com", "nflxvideo.net"])
            self.assertEqual(dialog.name, "netflix", "пустое название подставляется из сервиса")
            self.assertIn("2", dialog._v2fly_status.text())

    def test_dialog_shows_fallback_status_when_not_found(self) -> None:
        from ui.widgets import AddAppDialog

        with mock.patch("ui.widgets.fetch_v2fly_index", return_value=[]), \
             mock.patch("ui.widgets.fetch_v2fly_service_domains", return_value=[]), \
             mock.patch("ui.widgets.read_v2fly_index_cache", return_value=[]):
            dialog = AddAppDialog()
            self._drain()

            dialog._v2fly_combo.setEditText("unknown-service")
            dialog._v2fly_fetch_btn.click()
            self._drain()

            self.assertIn("Не найдено в базе", dialog._v2fly_status.text())
            self.assertEqual(dialog.domains, [])

    def test_dialog_merges_manually_typed_domains(self) -> None:
        # FIX-2: вручную введённые домены не затираются, а объединяются
        # с доменами v2fly: порядок сохраняется, дубликаты отбрасываются.
        from ui.widgets import AddAppDialog

        with mock.patch("ui.widgets.fetch_v2fly_index", return_value=["netflix"]), \
             mock.patch("ui.widgets.fetch_v2fly_service_domains",
                        return_value=["netflix.com", "nflxvideo.net", "new.example.org"]), \
             mock.patch("ui.widgets.read_v2fly_index_cache", return_value=[]):
            dialog = AddAppDialog()
            self._drain()

            # Пользователь уже ввёл домены вручную (один из них совпадёт).
            dialog._domains.setText("manual.example.com, netflix.com")
            dialog._v2fly_combo.setEditText("netflix")
            dialog._v2fly_fetch_btn.click()
            self._drain()

            self.assertEqual(
                dialog.domains,
                ["manual.example.com", "netflix.com", "nflxvideo.net", "new.example.org"],
            )
            self.assertIn("добавлены", dialog._v2fly_status.text())

    def test_dialog_fills_domains_when_field_empty(self) -> None:
        # Пустое поле — обычная замена (обратная совместимость).
        from ui.widgets import AddAppDialog

        with mock.patch("ui.widgets.fetch_v2fly_index", return_value=["netflix"]), \
             mock.patch("ui.widgets.fetch_v2fly_service_domains",
                        return_value=["netflix.com", "nflxvideo.net"]), \
             mock.patch("ui.widgets.read_v2fly_index_cache", return_value=[]):
            dialog = AddAppDialog()
            self._drain()

            dialog._v2fly_combo.setEditText("netflix")
            dialog._v2fly_fetch_btn.click()
            self._drain()

            self.assertEqual(dialog.domains, ["netflix.com", "nflxvideo.net"])


if __name__ == "__main__":
    unittest.main()
