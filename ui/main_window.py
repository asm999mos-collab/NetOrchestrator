"""Главное окно DPN: карточки, системный трей, watchdog и апдейтер."""

from __future__ import annotations

import logging
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, QThreadPool, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QCloseEvent, QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from core.calibrator import STEP_CHECKING, Calibrator, CalibrationResult
from core.checker import quick_check
from core.free_nodes import fetch_and_cache_nodes
from core.process_manager import EngineError, ProcessManager
from core.profiles import ENGINE_BYEDPI, ProfileStore
from core.settings import SettingsStore
from core.updater import Updater
from core.watchdog import Watchdog
from ui.styles import APP_STYLESHEET
from ui.widgets import AddAppDialog, AppCard, EditAppDialog, SettingsDialog, create_dpn_icon

log = logging.getLogger("netorchestrator.ui")

CARD_MIN_WIDTH = 370


def proxy_endpoint(settings_store: SettingsStore) -> str:
    """Адрес локального mixed-прокси для скриптов пользователя."""
    return f"127.0.0.1:{settings_store.value.mixed_port}"


def make_tray_icon() -> QIcon:
    """Иконка трея: фирменный логотип DPN (буква «D» в стиле Magnitude Dark)."""
    return create_dpn_icon()


class _EngineWorker(QObject):
    """Фоновое применение конфигурации движков."""

    finished = Signal(str)
    failed = Signal(str)

    def __init__(self, manager: ProcessManager, store: ProfileStore) -> None:
        super().__init__()
        self._manager = manager
        self._store = store

    def run(self) -> None:
        try:
            self._manager.start(self._store.all())
            active = self._store.active()
            if active:
                names = ", ".join(p.name for p in active)
                self.finished.emit(f"Движок запущен. Активные профили: {names}")
            else:
                self.finished.emit("Все профили выключены — движок остановлен")
        except EngineError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # noqa: BLE001 - не роняем GUI
            log.exception("Непредвиденная ошибка движка")
            self.failed.emit(f"Ошибка движка: {exc}")


class _LazyCheckWorker(QObject):
    """Lazy Check: быстрая проверка сохранённой стратегии профиля."""

    result = Signal(str, bool)  # profile_id, ok

    def __init__(self, store: ProfileStore, profile_id: str) -> None:
        super().__init__()
        self._store = store
        self._profile_id = profile_id

    def run(self) -> None:
        profile = self._store.get(self._profile_id)
        if profile is None or not profile.enabled:
            self.result.emit(self._profile_id, False)
            return
        # Lazy Check при клике по тумблеру: короткий дедлайн и низкий порог,
        # чтобы медленно стартующие страницы (RuTracker) не отбрасывались.
        # ByeDPI-профиль: ciadpi.exe + sing-box только что поднялись — даём
        # им время на инициализацию и увеличенный таймаут, иначе свежий
        # ByeDPI падал по таймауту через ~58 мс и запускал ложный откат
        # стратегии на zapret.
        timeout = 1.0
        if profile.active_engine == ENGINE_BYEDPI:
            time.sleep(1.0)
            timeout = 2.5
        ok = quick_check(profile.check_url, timeout=timeout, min_bytes=8192)
        self.result.emit(self._profile_id, ok)


class _CalibrationWorker(QObject):
    """Каскадная калибровка в фоне, с обновлением этапа на карточке."""

    stage = Signal(str, str)              # profile_id, текст этапа
    finished = Signal(object)             # CalibrationResult

    def __init__(self, calibrator: Calibrator, profile_id: str, deep: bool = False) -> None:
        super().__init__()
        self._calibrator = calibrator
        self._profile_id = profile_id
        self._deep = deep

    def run(self) -> None:
        try:
            result = self._calibrator.calibrate(
                self._profile_id, on_stage=self.stage.emit, deep=self._deep
            )
        except Exception as exc:  # noqa: BLE001
            log.exception("Ошибка калибровки")
            result = CalibrationResult(self._profile_id, False, "", f"Ошибка калибровки: {exc}")
        self.finished.emit(result)


class _UpdateWorker(QObject):
    """Обновление баз IP/доменов в фоне."""

    done = Signal(object)   # UpdateReport
    failed = Signal(str)

    def __init__(
        self,
        updater: Updater,
        force: bool = False,
        free_nodes_cache: Path | None = None,
    ) -> None:
        super().__init__()
        self._updater = updater
        self._force = force
        self._free_nodes_cache = free_nodes_cache

    def run(self) -> None:
        # Кэш публичных серверов для Шага 3 автопула: к моменту клика по
        # карточке список узлов уже лежит локально на диске. Ошибки сети
        # не должны мешать обновлению баз — fetch_and_cache_nodes их не бросает.
        if self._free_nodes_cache is not None:
            try:
                fetch_and_cache_nodes(self._free_nodes_cache)
            except Exception as exc:  # noqa: BLE001 - автопул не роняет апдейтер
                log.warning("Кэш свободных узлов не обновлён: %s", exc)
        if self._updater is None:
            self.done.emit(None)
            return
        try:
            self.done.emit(self._updater.update_all(force=self._force))
        except Exception as exc:  # noqa: BLE001 - апдейтер не должен ронять GUI
            log.exception("Ошибка обновления баз IP")
            self.failed.emit(str(exc))


class _Bridge(QObject):
    """Мост из фоновых потоков (watchdog/updater) в поток интерфейса."""

    message = Signal(str)
    recalibrate = Signal(str)


class MainWindow(QMainWindow):
    """Окно приложения: верхняя панель, сетка карточек, статус-бар, трей."""

    def __init__(
        self,
        store: ProfileStore,
        manager: ProcessManager,
        settings_store: SettingsStore,
        calibrator: Calibrator,
        updater: Updater | None = None,
        cleaner_warnings: list[str] | None = None,
    ) -> None:
        super().__init__()
        self._store = store
        self._manager = manager
        self._settings = settings_store
        self._calibrator = calibrator
        self._updater = updater
        self._cards: dict[str, AppCard] = {}
        self._engine_worker: _EngineWorker | None = None
        self._engine_dirty = False
        self._shutting_down = False
        self._busy_profiles: set[str] = set()
        self._update_worker: _UpdateWorker | None = None
        self._tray: QSystemTrayIcon | None = None

        self._bridge = _Bridge(self)
        self._bridge.message.connect(self._log)
        self._bridge.recalibrate.connect(self._on_watchdog_recalibrate)

        self._watchdog = Watchdog(
            store,
            settings_store,
            on_recalibrate=self._bridge.recalibrate.emit,
            on_message=self._bridge.message.emit,
            is_busy=lambda profile_id: profile_id in self._busy_profiles,
        )

        self.setWindowTitle("DPN")
        self.setWindowIcon(create_dpn_icon())
        self.resize(1080, 720)
        self.setMinimumSize(860, 560)
        self.setStyleSheet(APP_STYLESHEET)

        self._build_ui()
        self._reload_cards()
        self._update_engine_indicator()
        self._build_tray()

        for warning in cleaner_warnings or []:
            self._log(warning)

    # ------------------------------------------------------------------
    # Построение интерфейса
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget(self)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_top_bar())

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(20, 16, 20, 8)
        body_layout.setSpacing(12)

        header = QHBoxLayout()
        title = QLabel("Приложения")
        title.setObjectName("CardTitle")
        self._add_btn = QPushButton("+ Добавить приложение")
        self._add_btn.setObjectName("Primary")
        self._add_btn.setCursor(Qt.PointingHandCursor)
        self._add_btn.clicked.connect(self._on_add_app)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self._add_btn)
        body_layout.addLayout(header)

        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._grid_host = QWidget()
        self._grid = QGridLayout(self._grid_host)
        self._grid.setContentsMargins(0, 0, 4, 0)
        self._grid.setSpacing(14)
        self._grid.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self._scroll.setWidget(self._grid_host)
        body_layout.addWidget(self._scroll, 1)

        root.addWidget(body, 1)
        self.setCentralWidget(central)

        self.statusBar().showMessage("Готов к работе")
        missing = self._manager.missing_engines(self._store.all())
        if missing:
            self.statusBar().showMessage(
                "Нет бинарников движков: "
                + ", ".join(self._manager.engine_path(name).name for name in missing)
                + f" — скопируйте их в {self._manager.bin_dir}"
            )

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(20, 14, 20, 14)
        layout.setSpacing(16)

        titles = QVBoxLayout()
        titles.setSpacing(2)
        name = QLabel("DPN")
        name.setObjectName("AppName")
        subtitle = QLabel("Управление DPI-обходом и профилями трафика")
        subtitle.setObjectName("AppSubtitle")
        titles.addWidget(name)
        titles.addWidget(subtitle)
        layout.addLayout(titles)
        layout.addSpacing(24)

        self._engine_dot = QLabel("●")
        self._engine_dot.setObjectName("EngineDot")
        self._engine_status = QLabel("Движок: остановлен")
        self._engine_status.setObjectName("EngineStatus")
        layout.addWidget(self._engine_dot)
        layout.addWidget(self._engine_status)

        layout.addStretch(1)

        settings_btn = QPushButton("Настройки")
        settings_btn.setObjectName("Ghost")
        settings_btn.setCursor(Qt.PointingHandCursor)
        settings_btn.clicked.connect(self._on_settings)
        layout.addWidget(settings_btn)

        chip = QFrame()
        chip.setObjectName("ProxyChip")
        chip_layout = QHBoxLayout(chip)
        chip_layout.setContentsMargins(12, 6, 6, 6)
        chip_layout.setSpacing(10)
        chip_label = QLabel("Локальный прокси для скриптов:")
        chip_label.setObjectName("ProxyChipLabel")
        self._proxy_value = QLabel(proxy_endpoint(self._settings))
        self._proxy_value.setObjectName("ProxyChipValue")
        self._proxy_value.setTextInteractionFlags(Qt.TextSelectableByMouse)
        copy_btn = QPushButton("Копировать")
        copy_btn.setObjectName("Ghost")
        copy_btn.setCursor(Qt.PointingHandCursor)
        copy_btn.clicked.connect(self._on_copy_proxy)
        chip_layout.addWidget(chip_label)
        chip_layout.addWidget(self._proxy_value)
        chip_layout.addWidget(copy_btn)
        layout.addWidget(chip)

        return bar

    # ------------------------------------------------------------------
    # Системный трей
    # ------------------------------------------------------------------
    def _build_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            log.info("Системный трей недоступен — иконка не создаётся")
            return

        self._tray = QSystemTrayIcon(make_tray_icon(), self)
        self._tray.setToolTip("DPN")

        menu = QMenu(self)
        open_action = menu.addAction("Открыть DPN")
        open_action.triggered.connect(self._restore_from_tray)
        menu.addSeparator()
        copy_action = menu.addAction(f"Скопировать прокси ({proxy_endpoint(self._settings)})")
        copy_action.triggered.connect(self._on_copy_proxy)
        menu.addSeparator()
        exit_action = menu.addAction("Выход")
        exit_action.triggered.connect(self._on_tray_exit)

        self._tray.setContextMenu(menu)
        self._tray.activated.connect(self._on_tray_activated)
        self._tray.show()

    @Slot()
    def _restore_from_tray(self) -> None:
        self._shutting_down = False
        self.showNormal()
        self.raise_()
        self.activateWindow()

    @Slot(QSystemTrayIcon.ActivationReason)
    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            self._restore_from_tray()

    @Slot()
    def _on_tray_exit(self) -> None:
        """Полное завершение: сброс прокси и остановка движков."""
        self._shutting_down = True
        self._shutdown_and_quit()

    def _shutdown_and_quit(self) -> None:
        self._shutting_down = True
        # Отменяем калибровку и ждём все фоновые задачи.
        self._calibrator.request_cancel()
        self._watchdog.stop()
        QThreadPool.globalInstance().waitForDone(5000)
        self._manager.stop()
        if self._tray is not None:
            self._tray.hide()
        QApplication.instance().quit()

    # ------------------------------------------------------------------
    # Карточки
    # ------------------------------------------------------------------
    def _reload_cards(self) -> None:
        for card in self._cards.values():
            self._grid.removeWidget(card)
            card.deleteLater()
        self._cards.clear()

        profiles = self._store.all()
        for index, profile in enumerate(profiles):
            card = AppCard(profile)
            card.toggled.connect(self._on_card_toggled)
            card.calibrate.connect(self._on_calibrate)
            card.deep_calibrate.connect(self._on_deep_calibrate)
            card.delete_requested.connect(self._on_delete_app)
            card.edit_requested.connect(self._on_edit_profile)
            self._cards[profile.id] = card
            self._grid.addWidget(card, index // 2, index % 2)

        self._grid.setRowStretch(self._grid.rowCount(), 1)
        self._grid.setColumnStretch(2, 1)

    def resizeEvent(self, event) -> None:  # noqa: N802 - сигнатура Qt
        super().resizeEvent(event)
        # В момент resizeEvent viewport() имеет старую ширину (layout
        # активируется после обработчика события) — откладываем пересчёт
        # до следующей итерации цикла событий, когда скролл-область уже
        # изменена (регресс: колонки считались по устаревшей ширине).
        QTimer.singleShot(0, self._relayout_cards)

    def showEvent(self, event) -> None:  # noqa: N802 - сигнатура Qt
        super().showEvent(event)
        # Пересчёт колонок после show(): до show() viewport() имеет старую
        # ширину, и окно открывалось с одной колонкой до первого изменения
        # размера.
        QTimer.singleShot(0, self._relayout_cards)

    def _relayout_cards(self) -> None:
        available = self._scroll.viewport().width()
        # С учётом межколоночных отступов сетки (14px): каждая колонка
        # занимает CARD_MIN_WIDTH + 14, кроме последней.
        columns = max(1, (available + 14) // (CARD_MIN_WIDTH + 14))
        if columns == getattr(self, "_columns", None):
            return
        self._columns = columns
        for index, card in enumerate(self._cards.values()):
            self._grid.removeWidget(card)
            self._grid.addWidget(card, index // columns, index % columns)

    # ------------------------------------------------------------------
    # Слоты карточек
    # ------------------------------------------------------------------
    @Slot(str, bool)
    def _on_card_toggled(self, profile_id: str, enabled: bool) -> None:
        profile = self._store.set_enabled(profile_id, enabled)
        if profile is None:
            return
        self._log(f"Профиль «{profile.name}» — {'включён' if enabled else 'выключен'}")
        self._apply_engine()
        if enabled:
            self._lazy_check(profile_id)

    @Slot(str)
    def _on_calibrate(self, profile_id: str) -> None:
        if self._busy_profiles:
            self._log("Дождитесь завершения текущей калибровки")
            return
        profile = self._store.get(profile_id)
        if profile is None or profile_id in self._busy_profiles:
            return
        self._start_calibration(profile_id)

    @Slot(str)
    def _on_deep_calibrate(self, profile_id: str) -> None:
        """Этап 4Б-2: кнопка «Глубокая калибровка» на карточке."""
        if self._busy_profiles:
            self._log("Дождитесь завершения текущей калибровки")
            return
        profile = self._store.get(profile_id)
        if profile is None or profile_id in self._busy_profiles:
            return
        self._start_calibration(profile_id, deep=True)

    @Slot(str)
    def _on_edit_profile(self, profile_id: str) -> None:
        """Кнопка «Настроить»: ручное правка профиля и перезапуск движков."""
        profile = self._store.get(profile_id)
        if profile is None:
            return
        if profile_id in self._busy_profiles:
            self._log("Нельзя редактировать профиль во время калибровки")
            QMessageBox.warning(
                self,
                "Редактирование недоступно",
                "Профиль сейчас калибруется. Дождитесь завершения или отмените калибровку.",
            )
            return
        dialog = EditAppDialog(profile, self, proxy_url=self._settings.value.updater_proxy)
        if dialog.exec() != QDialog.Accepted:
            return
        updated = self._store.update(profile_id, **dialog.result_data())
        if updated is None:
            return
        self._reload_cards()
        self._log(f"Профиль «{updated.name}» обновлён")
        if updated.enabled:
            # Меняются привязки/движок/стратегия — движок перечитывает конфиг.
            self._restart_engines()

    def _restart_engines(self) -> None:
        """Полный перезапуск движков после правки профиля.

        ``ProcessManager.start`` сам выполняет stop + start под текущий
        набор профилей, поэтому достаточно поставить задачу применения
        через общую очередь ``_apply_engine`` (она не теряет повторные
        вызовы и откладывает применение на время калибровки).
        """
        self._apply_engine()

    @Slot()
    def _on_add_app(self) -> None:
        dialog = AddAppDialog(self, proxy_url=self._settings.value.updater_proxy)
        if dialog.exec() != QDialog.Accepted:
            return
        profile = self._store.add(dialog.name, dialog.processes, dialog.domains)
        self._reload_cards()
        self._log(f"Добавлено приложение «{profile.name}»")

    @Slot(str)
    def _on_delete_app(self, profile_id: str) -> None:
        if profile_id in self._busy_profiles:
            self._log("Нельзя удалить профиль во время калибровки")
            QMessageBox.warning(
                self,
                "Удаление недоступно",
                "Профиль сейчас калибруется. Дождитесь завершения или отмените калибровку.",
            )
            return
        profile = self._store.get(profile_id)
        name = profile.name if profile else profile_id
        answer = QMessageBox.question(
            self,
            "Удалить профиль",
            f"Удалить профиль «{name}»?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        self._store.remove(profile_id)
        self._reload_cards()
        self._log(f"Удалён профиль «{name}»")
        self._apply_engine()

    @Slot()
    def _on_copy_proxy(self) -> None:
        endpoint = proxy_endpoint(self._settings)
        QApplication.clipboard().setText(endpoint)
        self._log(f"Прокси {endpoint} скопирован в буфер обмена")

    @Slot()
    def _on_settings(self) -> None:
        current = self._settings.value
        dialog = SettingsDialog(
            current,
            last_update_text=self._last_update_text(),
            update_now=self._run_update_now,
            parent=self,
            settings_store=self._settings,
            profile_store=self._store,
        )
        # Импорт настроек/профилей из диалога: перерисовать карточки и
        # переприменить движки (профили могли измениться).
        dialog.imported.connect(self._on_settings_imported)
        if dialog.exec() != QDialog.Accepted:
            return
        self._settings.save(
            fallback_url=dialog.fallback_url,
            doh_url=dialog.doh_url,
            github_mirror=dialog.github_mirror,
            updater_proxy=dialog.updater_proxy,
            minimize_to_tray=dialog.minimize_to_tray,
            lists_auto_update=dialog.lists_auto_update,
            block_quic=dialog.block_quic,
        )
        self._proxy_value.setText(proxy_endpoint(self._settings))
        self._log("Настройки сохранены")
        self._apply_engine()

    @Slot()
    def _on_settings_imported(self) -> None:
        """Импорт настроек/профилей завершён: обновить карточки и движки."""
        self._reload_cards()
        self._proxy_value.setText(proxy_endpoint(self._settings))
        self._log("Настройки и профили импортированы")
        self._apply_engine()

    # ------------------------------------------------------------------
    # Базы IP/доменов
    # ------------------------------------------------------------------
    def _last_update_text(self) -> str:
        if self._updater is None:
            return "апдейтер недоступен"
        moment = self._updater.last_update()
        if moment is None:
            return "ещё не обновлялись"
        return moment.astimezone().strftime("%d.%m.%Y %H:%M")

    def start_background_services(self) -> None:
        """Запускается после show(): watchdog + фоновая проверка баз IP."""
        self._watchdog.start()
        # Кэш публичных серверов (Шаг 3 автопул) обновляем всегда при старте,
        # даже если автообновление баз отключено в настройках.
        self._start_update(force=False, quiet=True)

    def _start_update(self, force: bool, quiet: bool = False) -> None:
        if self._update_worker is not None:
            return
        if not quiet:
            self._log("Обновляю базы IP и доменов…")
        cache_path = self._manager.singbox_config_path.parent / "free_nodes.json"
        if self._updater is None:
            # Апдейтера нет — обновляем только кэш свободных узлов.
            worker = _UpdateWorker(None, force=force, free_nodes_cache=cache_path)
            worker.done.connect(lambda _report: setattr(self, "_update_worker", None))
            worker.failed.connect(self._on_update_failed)
            QThreadPool.globalInstance().start(worker.run)
            return
        self._update_worker = _UpdateWorker(self._updater, force=force, free_nodes_cache=cache_path)
        self._update_worker.done.connect(self._on_update_done)
        self._update_worker.failed.connect(self._on_update_failed)
        QThreadPool.globalInstance().start(self._update_worker.run)

    def _run_update_now(self):
        """Синхронная обёртка для диалога настроек (вызывается в пуле потоков)."""
        if self._updater is None:
            return None
        return self._updater.update_all(force=True)

    @Slot(object)
    def _on_update_done(self, report) -> None:
        self._update_worker = None
        if report is not None:
            self._log(f"Базы IP/доменов: {report.summary()}")

    @Slot(str)
    def _on_update_failed(self, message: str) -> None:
        self._update_worker = None
        self._log(f"Не удалось обновить базы IP: {message}")

    # ------------------------------------------------------------------
    # Lazy Check и калибровка
    # ------------------------------------------------------------------
    def _lazy_check(self, profile_id: str) -> None:
        worker = _LazyCheckWorker(self._store, profile_id)
        worker.result.connect(self._on_lazy_result)
        QThreadPool.globalInstance().start(worker.run)

    @Slot(str, bool)
    def _on_lazy_result(self, profile_id: str, ok: bool) -> None:
        profile = self._store.get(profile_id)
        if profile is None or not profile.enabled:
            return  # выключенные карточки не трогаем
        if ok:
            self._log(f"«{profile.name}»: сохранённая стратегия работает")
            return
        self._log(f"«{profile.name}»: стратегия не сработала — запускаю калибровку")
        self._start_calibration(profile_id)

    @Slot(str)
    def _on_watchdog_recalibrate(self, profile_id: str) -> None:
        """Watchdog обнаружил деградацию профиля."""
        profile = self._store.get(profile_id)
        if profile is None or not profile.enabled:
            return
        if self._busy_profiles:
            self._log("Watchdog: перекалибровка отложена — идёт другая калибровка")
            return
        self._start_calibration(profile_id)

    def _start_calibration(self, profile_id: str, deep: bool = False) -> None:
        if self._shutting_down or profile_id in self._busy_profiles:
            return
        # Вторая калибровка параллельно с первой запрещена: оба прогона
        # перезапускают одни и те же движки и порты.
        if self._busy_profiles:
            self._log("Дождитесь завершения текущей калибровки")
            return
        profile = self._store.get(profile_id)
        if profile is None:
            return
        self._busy_profiles.add(profile_id)
        # Новый прогон: сбрасываем флаг отмены, возможно выставленный
        # предыдущим (или отменой при закрытии окна).
        self._calibrator.reset_cancel()
        card = self._cards.get(profile_id)
        if card is not None:
            card.set_busy(True)
            card.set_calibration_status(STEP_CHECKING)

        worker = _CalibrationWorker(self._calibrator, profile_id, deep=deep)
        worker.stage.connect(self._on_calibration_stage)
        worker.finished.connect(self._on_calibration_done)
        QThreadPool.globalInstance().start(worker.run)

    @Slot(str, str)
    def _on_calibration_stage(self, profile_id: str, text: str) -> None:
        card = self._cards.get(profile_id)
        if card is not None:
            card.set_calibration_status(text)
        self._log(text)

    @Slot(object)
    def _on_calibration_done(self, result: CalibrationResult) -> None:
        self._busy_profiles.discard(result.profile_id)
        profile = self._store.get(result.profile_id)
        card = self._cards.get(result.profile_id)
        if card is not None:
            card.set_busy(False)
            card.set_calibration_status("" if result.success else result.message)
            if result.success:
                card.set_engine(result.engine)
        if profile is not None:
            if result.cancelled:
                outcome = "калибровка отменена"
            elif result.success:
                outcome = f"калибровка успешна — {result.message}"
            else:
                outcome = f"калибровка не удалась: {result.message}"
            self._log(f"«{profile.name}»: {outcome}")
        self._update_engine_indicator()
        self._apply_engine()

    # ------------------------------------------------------------------
    # Движок: очередь применения
    # ------------------------------------------------------------------
    def _apply_engine(self) -> None:
        """Ставит задачу применения конфига; повторные вызовы не теряются.

        Во время калибровки применение откладывается: калибровщик сам
        перезапускает движки на каждом пресете, и лишний перезапуск только
        мешал бы проверкам.
        """
        if self._shutting_down:
            return
        if self._busy_profiles:
            self._engine_dirty = True
            return
        if self._engine_worker is not None:
            self._engine_dirty = True
            return

        self._engine_worker = _EngineWorker(self._manager, self._store)
        self._engine_worker.finished.connect(self._on_engine_done)
        self._engine_worker.failed.connect(self._on_engine_failed)
        QThreadPool.globalInstance().start(self._engine_worker.run)

    @Slot(str)
    def _on_engine_done(self, message: str) -> None:
        self._engine_worker = None
        self._log(message)
        self._update_engine_indicator()
        self._sync_cards_engine_state(self._manager.is_running)
        self._flush_engine_queue()

    @Slot(str)
    def _on_engine_failed(self, message: str) -> None:
        self._engine_worker = None
        self._log(message)
        self._update_engine_indicator()
        # Кнопки включённых профилей остаются в состоянии «ожидания»
        # (вращающаяся обводка) — движок не подтвердил запуск.
        if not self._shutting_down:
            QMessageBox.warning(self, "Движок", message)
        self._flush_engine_queue()

    def _sync_cards_engine_state(self, running: bool) -> None:
        """Синхронизирует кнопки питания карточек с состоянием движка.

        После успешного применения конфига включённые профили получают
        ровную ледяную обводку «ВКЛ» (вращение «ожидания» прекращается);
        выключенные — «ВЫКЛ». Состояние берётся из хранилища свежим:
        профиль карточки мог устареть.
        """
        for card in self._cards.values():
            profile = self._store.get(card.profile_id)
            if profile is None:
                continue
            card.confirm_engine(running, profile.enabled)

    def _flush_engine_queue(self) -> None:
        """Если во время работы воркера были изменения — применяем их сразу."""
        if not self._engine_dirty or self._shutting_down or self._busy_profiles:
            return
        self._engine_dirty = False
        self._apply_engine()

    def _update_engine_indicator(self) -> None:
        running = self._manager.is_running
        self._engine_status.setText("Движок: работает" if running else "Движок: остановлен")
        self._engine_status.setProperty("running", "true" if running else "false")
        self._engine_status.style().unpolish(self._engine_status)
        self._engine_status.style().polish(self._engine_status)

    def _log(self, message: str) -> None:
        log.info(message)
        self.statusBar().showMessage(message, 8000)
        if self._tray is not None and not self.isVisible():
            self._tray.showMessage("DPN", message, QIcon(), 4000)

    def notify(self, message: str) -> None:
        """Публичный вход для фоновых сервисов (апдейтер, watchdog)."""
        self._log(message)

    # ------------------------------------------------------------------
    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        """Крестик: сворачиваем в трей (по умолчанию) или завершаемся."""
        if (
            not self._shutting_down
            and self._settings.value.minimize_to_tray
            and self._tray is not None
        ):
            event.ignore()
            self.hide()
            self._tray.showMessage(
                "DPN",
                "Приложение свёрнуто в трей. «Выход» — в контекстном меню значка.",
                QIcon(),
                3000,
            )
            return

        event.ignore()
        self._shutdown_and_quit()