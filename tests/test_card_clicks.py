"""Регресс-тест кликов внутри карточек AppCard в MainWindow.

Баг: ``AppCard`` ставил динамическое свойство ``enabled`` (``setProperty
("enabled", profile.enabled)``), которое совпадает со встроенным свойством
QWidget ``enabled``. Для выключенного профиля это отключало всю карточку
целиком — тумблер и кнопки «Калибровка»/«Глубокая калибровка»/«Удалить»
становились неактивными и клики мыши не доходили до слотов MainWindow
(кнопка «Настройки» на верхней панели работала, потому что она вне карточки).

Тест проверяет реальным ``QTest.mouseClick`` по координатам виджетов, что
сигналы карточки доходят до слотов ``MainWindow``.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication


class CardClickTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])
        # Метрики продакшн-шрифта: в Windows системный GUI-шрифт — Segoe UI
        # 9pt, его приложение наследует автоматически. Offscreen-платформа
        # использует резервный шрифт ~1.9x шире, что искажает
        # minimumSizeHint — загружаем настоящий Segoe UI, чтобы тест
        # соответствовал реальному окружению.
        font_id = QFontDatabase.addApplicationFont("C:/Windows/Fonts/segoeui.ttf")
        if font_id != -1:
            cls._app.setFont(QFont("Segoe UI", 9))

    def setUp(self) -> None:
        from core.calibrator import Calibrator
        from core.process_manager import ProcessManager
        from core.profiles import Profile, ProfileStore
        from core.settings import SettingsStore
        from ui.main_window import MainWindow

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)

        self.store = ProfileStore(root / "profiles.json")
        self.store._profiles = [
            Profile(name="TestApp", processes=["test.exe"], domains=["test.com"])
        ]
        self.settings_store = SettingsStore(root / "settings.json")
        self.manager = ProcessManager(
            root / "bin", root / "hostlists", root / "configs", self.settings_store
        )
        self.calibrator = Calibrator(self.store, self.manager)

        self.window = MainWindow(
            self.store, self.manager, self.settings_store, self.calibrator
        )
        self.window.resize(1080, 720)
        self.window.show()
        self._app.processEvents()
        self.addCleanup(self.window.close)

        self.card = next(iter(self.window._cards.values()))
        self.profile_id = self.card.profile.id

        # Слоты MainWindow подменяем записью вызовов: реальные слоты
        # запускают движки/калибровку в фоне и модальные диалоги.
        self.calls: list[tuple] = []
        patchers = [
            mock.patch.object(
                self.window, "_on_card_toggled",
                lambda pid, en: self.calls.append(("toggled", pid, en)),
            ),
            mock.patch.object(
                self.window, "_on_calibrate",
                lambda pid: self.calls.append(("calibrate", pid)),
            ),
            mock.patch.object(
                self.window, "_on_deep_calibrate",
                lambda pid: self.calls.append(("deep", pid)),
            ),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _click(self, widget) -> None:
        QTest.mouseClick(widget, Qt.LeftButton, Qt.NoModifier, widget.rect().center())
        self._app.processEvents()

    def test_card_is_enabled_for_disabled_profile(self) -> None:
        # Регресс: свойство ``enabled`` больше не должно отключать карточку.
        self.assertTrue(self.card.isEnabled())
        self.assertTrue(self.card._toggle.isEnabled())
        self.assertTrue(self.card._calibrate_btn.isEnabled())
        self.assertTrue(self.card._deep_calibrate_btn.isEnabled())

    def test_toggle_click_reaches_main_window(self) -> None:
        self._click(self.card._toggle)
        self.assertIn(("toggled", self.profile_id, True), self.calls)

    def test_calibrate_click_reaches_main_window(self) -> None:
        self._click(self.card._calibrate_btn)
        self.assertIn(("calibrate", self.profile_id), self.calls)

    def test_deep_calibrate_click_reaches_main_window(self) -> None:
        self._click(self.card._deep_calibrate_btn)
        self.assertIn(("deep", self.profile_id), self.calls)

    def test_edit_click_reaches_main_window(self) -> None:
        # Кнопка «Настроить» должна эмиссить edit_requested с profile_id.
        with mock.patch.object(
            self.window, "_on_edit_profile",
            lambda pid: self.calls.append(("edit", pid)),
        ):
            self._click(self.card._edit_btn)
        self.assertIn(("edit", self.profile_id), self.calls)

    def test_edit_dialog_saves_profile(self) -> None:
        """EditAppDialog: результат сохраняется через ProfileStore.update."""
        from ui.widgets import EditAppDialog

        profile = self.store.get(self.profile_id)
        dialog = EditAppDialog(profile)
        dialog._name.setText("TestApp Renamed")
        dialog._processes.setText("test.exe, updater.exe")
        dialog._domains.setPlainText("test.com\nnew.example.com")
        # Движок — ByeDPI, стратегия — its args.
        engine_index = dialog._engine.findData("byedpi")
        self.assertGreaterEqual(engine_index, 0)
        dialog._engine.setCurrentIndex(engine_index)
        dialog._strategy.setText("--oob 1")
        # Включаем гибридный режим.
        dialog._hybrid_check.setChecked(True)

        data = dialog.result_data()
        self.assertEqual(data["name"], "TestApp Renamed")
        self.assertEqual(data["processes"], ["test.exe", "updater.exe"])
        self.assertEqual(data["domains"], ["test.com", "new.example.com"])
        self.assertEqual(data["active_engine"], "byedpi")
        self.assertEqual(data["strategy_args"], ["--oob", "1"])
        self.assertTrue(data["hybrid_mode"])

        updated = self.store.update(self.profile_id, **data)
        self.assertIsNotNone(updated)
        self.assertEqual(updated.name, "TestApp Renamed")
        self.assertEqual(updated.active_engine, "byedpi")
        self.assertEqual(updated.strategy_args, ["--oob", "1"])
        self.assertTrue(updated.hybrid_mode)

    def test_edit_dialog_merge_domains_no_duplicates(self) -> None:
        """«Дополнить из v2fly» не создаёт дубликатов (регистр не важен)."""
        from ui.widgets import EditAppDialog

        profile = self.store.get(self.profile_id)
        dialog = EditAppDialog(profile)
        dialog._domains.setPlainText("test.com\nDiscord.com")
        merged = dialog.merge_domains(["discord.com", "new.example.com", "TEST.COM"])
        self.assertEqual(merged, ["test.com", "discord.com", "new.example.com"])

    def test_delete_click_reaches_main_window(self) -> None:
        with mock.patch.object(
            self.window, "_on_delete_app",
            lambda pid: self.calls.append(("delete", pid)),
        ):
            self._click(self.card._delete_btn)
        self.assertIn(("delete", self.profile_id), self.calls)

    def test_set_enabled_sync_keeps_card_enabled(self) -> None:
        # Синхронизация состояния из хранилища не должна отключать карточку.
        self.card.set_enabled(True)
        self.card.set_enabled(False)
        self.assertTrue(self.card.isEnabled())
        self.assertTrue(self.card._toggle.isEnabled())

    def test_card_badge_shows_engine(self) -> None:
        """Бейдж карточки показывает движок, а не пресет."""
        from ui.widgets import AppCard

        profile = self.store.get(self.profile_id)
        card = AppCard(profile)
        self.assertEqual(card._engine_badge.text(), "Zapret")

        self.store.update(self.profile_id, active_engine="byedpi")
        profile = self.store.get(self.profile_id)
        card = AppCard(profile)
        self.assertEqual(card._engine_badge.text(), "ByeDPI")

    def test_card_badge_shows_hybrid_mode(self) -> None:
        """Бейдж карточки показывает 'ByeDPI + Zapret' при hybrid_mode=True."""
        from ui.widgets import AppCard

        profile = self.store.get(self.profile_id)
        self.store.update(self.profile_id, active_engine="byedpi", hybrid_mode=True)
        profile = self.store.get(self.profile_id)
        card = AppCard(profile)
        self.assertEqual(card._engine_badge.text(), "ByeDPI + Zapret")

    def test_card_set_engine_respects_hybrid_mode(self) -> None:
        """Метод set_engine учитывает hybrid_mode."""
        from ui.widgets import AppCard

        profile = self.store.get(self.profile_id)
        self.store.update(self.profile_id, active_engine="byedpi", hybrid_mode=True)
        profile = self.store.get(self.profile_id)
        card = AppCard(profile)
        # Изначально бейдж показывает "ByeDPI + Zapret".
        self.assertEqual(card._engine_badge.text(), "ByeDPI + Zapret")
        # set_engine не должен менять бейдж, если hybrid_mode=True.
        card.set_engine("zapret")
        self.assertEqual(card._engine_badge.text(), "ByeDPI + Zapret")

    # ------------------------------------------------------------------
    # Регресс вёрстки: 4 кнопки в два ряда, минимальная ширина карточки
    # и число колонок сетки с учётом отступов.
    # ------------------------------------------------------------------
    def test_card_buttons_split_into_two_rows(self) -> None:
        """Кнопки действий разбиты на два ряда: ряд 1 — Калибровка +
        Глубокая калибровка, ряд 2 — Настроить + Удалить. Одна длинная
        строка из 4 кнопок раздувала минимальную ширину карточки, и правая
        колонка уезжала за край окна."""
        from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout

        root = self.card.layout()
        # Последний layout-элемент корневого QVBoxLayout — vbox с рядами.
        actions_box = None
        for i in range(root.count() - 1, -1, -1):
            item = root.itemAt(i)
            if item is not None and item.layout() is not None:
                actions_box = item.layout()
                break
        self.assertIsInstance(actions_box, QVBoxLayout)
        self.assertEqual(actions_box.count(), 2)
        row1 = actions_box.itemAt(0).layout()
        row2 = actions_box.itemAt(1).layout()
        self.assertIsInstance(row1, QHBoxLayout)
        self.assertIsInstance(row2, QHBoxLayout)

        def row_widgets(row) -> list:
            return [
                row.itemAt(i).widget()
                for i in range(row.count())
                if row.itemAt(i).widget() is not None
            ]

        self.assertEqual(
            row_widgets(row1), [self.card._calibrate_btn, self.card._deep_calibrate_btn]
        )
        self.assertEqual(row_widgets(row2), [self.card._edit_btn, self.card._delete_btn])

    def test_card_min_width_fits_two_button_rows(self) -> None:
        """Минимальная ширина карточки с двумя рядами кнопок не превышает
        370px — иначе сетка не помещает колонки в окно."""
        self.assertLessEqual(self.card.minimumSizeHint().width(), 370)

    def test_relayout_cards_gap_aware_columns(self) -> None:
        """_relayout_cards считает колонки с учётом отступов сетки (14px):
        max(1, (available + 14) // (CARD_MIN_WIDTH + 14)), CARD_MIN_WIDTH=370.
        Регресс: старая формула ``available // 320`` при viewport 1040px
        давала 3 колонки, и правая колонка уезжала за край окна."""
        from ui.main_window import CARD_MIN_WIDTH

        self.assertEqual(CARD_MIN_WIDTH, 370)

        def expected_columns() -> int:
            available = self.window._scroll.viewport().width()
            return max(1, (available + 14) // (CARD_MIN_WIDTH + 14))

        # Колонки пересчитаны после show() по актуальной ширине viewport
        # (до show() viewport имеет старую ширину — см. showEvent).
        self.assertEqual(self.window._columns, expected_columns())
        # При ширине окна 1080px viewport ≈ 1040px: новая формула даёт
        # 2 колонки, старая (1040 // 320) дала бы 3.
        self.window.resize(1080, 720)
        self._app.processEvents()
        self.assertEqual(self.window._columns, expected_columns())
        self.assertEqual(self.window._columns, 2)
        # Окно не может стать уже setMinimumSize(860, 560) — колонки всё
        # равно соответствуют фактической ширине viewport. Топ-бар (мин.
        # hint ~1039px) сжимается и НЕ растягивает окно шире 860px.
        self.window.resize(500, 720)
        self._app.processEvents()
        self.assertEqual(self.window._columns, expected_columns())
        # Топ-бар не растягивает окно шире setMinimumSize(860): окно
        # сжимается до 860px, а не до 1039px (мин. hint топ-бара).
        self.assertEqual(self.window.width(), 860)


if __name__ == "__main__":
    unittest.main()
