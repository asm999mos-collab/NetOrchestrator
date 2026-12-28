"""Карточка приложения, диалог добавления профиля и окно настроек."""

from __future__ import annotations

import logging
from pathlib import Path

import shiboken6
from PySide6.QtCore import QThreadPool, QPointF, QRectF, Qt, Signal, Slot, QTimer
from PySide6.QtGui import (
    QColor,
    QConicalGradient,
    QFont,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPen,
    QPixmap,
    QPolygonF,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QCompleter,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.profiles import (
    BYEDPI_PRESETS,
    ENGINE_BYEDPI,
    ENGINE_SINGBOX,
    ENGINE_ZAPRET,
    ZAPRET_PRESETS,
    Profile,
    ProfileStore,
)
from core.settings import (
    Settings,
    SettingsStore,
    disable_autostart,
    enable_autostart,
    export_settings_file,
    import_settings_file,
    is_autostart_enabled,
)
from core.updater import (
    POPULAR_V2FLY_SERVICES,
    UpdateReport,
    fetch_v2fly_index,
    fetch_v2fly_service_domains,
    read_v2fly_index_cache,
)

log = logging.getLogger("netorchestrator.ui")

ENGINE_LABELS = {"zapret": "Zapret", "byedpi": "ByeDPI", "singbox": "sing-box"}

#: Движок обхода в диалоге «Настроить»: (подпись, значение profile.active_engine).
ENGINE_CHOICES: tuple[tuple[str, str], ...] = (
    ("Zapret (winws.exe — драйвер ядра)", ENGINE_ZAPRET),
    ("ByeDPI (ciadpi.exe — локальный SOCKS5)", ENGINE_BYEDPI),
    ("sing-box (резервный туннель)", ENGINE_SINGBOX),
)

#: Пункт «своя команда»: аргументы пользователь вводит вручную.
CUSTOM_PRESET_LABEL = "Своя команда (вручную)"


def presets_for_engine(engine: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Пресеты стратегии для движка обхода (пусто — у sing-box их нет)."""
    if engine == ENGINE_ZAPRET:
        return ZAPRET_PRESETS
    if engine == ENGINE_BYEDPI:
        return BYEDPI_PRESETS
    return ()


class EditAppDialog(QDialog):
    """Ручное редактирование профиля: привязки, движок обхода и стратегия.

    В отличие от калибровки, здесь пользователь сам выбирает движок
    (zapret / ByeDPI / sing-box), пресет стратегии и домены. Диалог ничего
    не сохраняет сам — :meth:`result_data` отдаёт словарь, а хранилище
    обновляет MainWindow.

    Блок «Дополнить из v2fly» подтягивает домены сервиса из
    v2fly/domain-list-community в фоновом потоке и **дополняет** уже
    введённые, не затирая их и не создавая дубликатов.
    """

    #: Результат загрузки доменов сервиса: (домены, ошибка).
    v2fly_domains_ready = Signal(list, str)

    def __init__(
        self,
        profile: Profile,
        parent: QWidget | None = None,
        proxy_url: str = "",
    ) -> None:
        super().__init__(parent)
        self._profile = profile
        self._proxy_url = (proxy_url or "").strip()
        self._v2fly_busy = False
        self.setWindowTitle(f"Настроить — {profile.name or 'профиль'}")
        self.setModal(True)
        self.setMinimumWidth(520)

        self.v2fly_domains_ready.connect(self._on_v2fly_domains)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        form = QFormLayout()
        form.setSpacing(10)
        form.setLabelAlignment(Qt.AlignLeft)

        self._name = QLineEdit(profile.name, self)
        self._name.setPlaceholderText("Например: Discord")
        self._processes = QLineEdit(", ".join(profile.processes), self)
        self._processes.setPlaceholderText("Discord.exe, Update.exe")
        self._domains = QPlainTextEdit(self)
        self._domains.setPlainText("\n".join(profile.domains))
        self._domains.setPlaceholderText("discord.com\n gateway.discord.gg")
        self._domains.setFixedHeight(110)

        for label_text, widget in (
            ("Название", self._name),
            ("Процессы (.exe через запятую)", self._processes),
        ):
            label = QLabel(label_text, self)
            label.setObjectName("FieldLabel")
            form.addRow(label, widget)

        domains_label = QLabel("Домены (по одному на строку)", self)
        domains_label.setObjectName("FieldLabel")
        form.addRow(domains_label, self._domains)

        layout.addLayout(form)
        layout.addLayout(self._build_v2fly_row())

        engine_form = QFormLayout()
        engine_form.setSpacing(10)
        engine_form.setLabelAlignment(Qt.AlignLeft)

        self._engine = QComboBox(self)
        for label_text, engine_id in ENGINE_CHOICES:
            self._engine.addItem(label_text, engine_id)
        self._engine.setToolTip(
            "Zapret перехватывает пакеты драйвером ядра; ByeDPI поднимает "
            "локальный SOCKS5 (его использует sing-box); sing-box — резервный "
            "туннель через свой сервер."
        )
        self._engine.currentIndexChanged.connect(self._on_engine_changed)

        self._preset = QComboBox(self)
        self._preset.setToolTip(
            "Готовая комбинация аргументов движка. «Своя команда» — аргументы "
            "вводятся вручную в поле ниже."
        )
        self._preset.currentIndexChanged.connect(self._on_preset_changed)

        self._strategy = QLineEdit(self)
        self._strategy.setPlaceholderText("--oob 1")
        self._strategy.setToolTip("Аргументы стратегии через пробел")

        for label_text, widget in (
            ("Движок обхода", self._engine),
            ("Пресет стратегии", self._preset),
            ("Аргументы стратегии", self._strategy),
        ):
            label = QLabel(label_text, self)
            label.setObjectName("FieldLabel")
            engine_form.addRow(label, widget)

        layout.addLayout(engine_form)

        # Гибридный режим: TCP/HTTPS через ByeDPI + UDP/QUIC через Zapret.
        self._hybrid_check = QCheckBox(
            "Гибридный режим: TCP/HTTPS через ByeDPI + UDP/QUIC через Zapret"
        )
        self._hybrid_check.setChecked(profile.hybrid_mode)
        self._hybrid_check.setToolTip(
            "Включает одновременную работу ByeDPI (для TCP/HTTPS) и Zapret "
            "(для UDP/QUIC). Полезно для Discord и других приложений с голосом."
        )
        layout.addWidget(self._hybrid_check)

        self._hint = QLabel("")
        self._hint.setObjectName("FieldLabel")
        self._hint.setWordWrap(True)
        layout.addWidget(self._hint)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, self)
        buttons.button(QDialogButtonBox.Ok).setObjectName("Primary")
        buttons.button(QDialogButtonBox.Ok).setText("Сохранить")
        buttons.button(QDialogButtonBox.Cancel).setObjectName("Ghost")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self._load_profile()

    # ------------------------------------------------------------------
    # Инициализация из профиля
    # ------------------------------------------------------------------
    def _load_profile(self) -> None:
        """Заполняет форму текущим состоянием профиля."""
        index = self._engine.findData(self._profile.active_engine)
        if index < 0:
            index = 0
        # Signals блокируем: переключение движка/пресета перезаписало бы
        # аргументы профиля аргументами пресета по умолчанию.
        self._engine.blockSignals(True)
        self._engine.setCurrentIndex(index)
        self._engine.blockSignals(False)
        self._rebuild_presets(select_args=list(self._profile.strategy_args))

    def _build_v2fly_row(self) -> QHBoxLayout:
        """Строка «Дополнить домены из базы сервисов v2fly»."""
        row = QHBoxLayout()
        row.setSpacing(8)
        self._v2fly_combo = QComboBox(self)
        self._v2fly_combo.setEditable(True)
        self._v2fly_combo.setInsertPolicy(QComboBox.NoInsert)
        self._v2fly_combo.setPlaceholderText("Сервис v2fly: discord, telegram, …")
        completer = QCompleter(self._v2fly_combo)
        completer.setFilterMode(Qt.MatchContains)
        completer.setCaseSensitivity(Qt.CaseInsensitive)
        self._v2fly_combo.setCompleter(completer)
        self._set_v2fly_items(read_v2fly_index_cache() or list(POPULAR_V2FLY_SERVICES))

        self._v2fly_btn = QPushButton("Дополнить из v2fly", self)
        self._v2fly_btn.setObjectName("SecondaryButton")
        self._v2fly_btn.setCursor(Qt.PointingHandCursor)
        self._v2fly_btn.setToolTip(
            "Скачать домены сервиса из v2fly/domain-list-community и добавить "
            "их к уже введённым (без дубликатов)"
        )
        self._v2fly_btn.clicked.connect(self._on_v2fly_fetch)

        row.addWidget(self._v2fly_combo, 1)
        row.addWidget(self._v2fly_btn)
        return row

    def _set_v2fly_items(self, names: list[str]) -> None:
        current = self._v2fly_combo.currentText().strip()
        self._v2fly_combo.blockSignals(True)
        self._v2fly_combo.clear()
        self._v2fly_combo.addItems(sorted(set(names)))
        if current:
            self._v2fly_combo.setEditText(current)
        self._v2fly_combo.blockSignals(False)
        completer = self._v2fly_combo.completer()
        if completer is not None:
            completer.setModel(self._v2fly_combo.model())

    # ------------------------------------------------------------------
    # Пресеты стратегии
    # ------------------------------------------------------------------
    def _rebuild_presets(self, select_args: list[str] | None = None) -> None:
        """Пересобирает список пресетов под текущий движок.

        ``select_args`` — аргументы, которые нужно отметить выбранным
        пресетом (или ``None`` — выбрать первый пресет движка).
        """
        engine = self._engine.currentData() or ENGINE_ZAPRET
        presets = presets_for_engine(engine)
        self._preset.blockSignals(True)
        self._preset.clear()
        for name, args in presets:
            self._preset.addItem(name, list(args))
        self._preset.addItem(CUSTOM_PRESET_LABEL, [])

        target = list(select_args) if select_args is not None else None
        index = self._preset.count() - 1  # по умолчанию — «Своя команда»
        if target:
            for row in range(self._preset.count()):
                if list(self._preset.itemData(row) or []) == target:
                    index = row
                    break
        self._preset.setCurrentIndex(index)
        self._preset.blockSignals(False)

        if index < self._preset.count() - 1:
            # Выбран готовый пресет — показываем его аргументы.
            self._strategy.setText(" ".join(self._preset.currentData() or []))
        elif target:
            # Профиль уже содержит свою команду — не затираем её.
            self._strategy.setText(" ".join(target))
        elif not self._strategy.text().strip():
            self._strategy.setText("")

    @Slot(int)
    def _on_engine_changed(self, _index: int) -> None:
        """Смена движка: список пресетов обновляется под новый движок."""
        self._rebuild_presets(select_args=None)

    @Slot(int)
    def _on_preset_changed(self, _index: int) -> None:
        """Смена пресета: поле аргументов заполняется аргументами пресета."""
        args = self._preset.currentData()
        if args:
            self._strategy.setText(" ".join(args))

    # ------------------------------------------------------------------
    # Импорт доменов из v2fly
    # ------------------------------------------------------------------
    @Slot()
    def _on_v2fly_fetch(self) -> None:
        service = self._v2fly_combo.currentText().strip()
        if not service or self._v2fly_busy:
            return
        self._v2fly_busy = True
        self._v2fly_btn.setEnabled(False)
        self._hint.setText(f"Загружаю домены «{service}»…")

        def task() -> None:
            try:
                domains = fetch_v2fly_service_domains(service, self._proxy_url or None)
                error = ""
            except Exception as exc:  # noqa: BLE001 - не роняем диалог
                domains, error = [], str(exc)
            _safe_emit(self, self.v2fly_domains_ready, list(domains), error)

        QThreadPool.globalInstance().start(task)

    @Slot(list, str)
    def _on_v2fly_domains(self, domains: list, error: str) -> None:
        self._v2fly_busy = False
        self._v2fly_btn.setEnabled(True)
        if error or not domains:
            self._hint.setText("Не найдено в базе — введите домены вручную")
            return
        merged = self.merge_domains(domains)
        self._domains.setPlainText("\n".join(merged))
        self._hint.setText(f"Добавлено доменов: {len(merged)} (дубликаты отброшены)")

    def merge_domains(self, incoming: list[str]) -> list[str]:
        """Объединяет введённые домены с новыми без дубликатов (регистр не важен)."""
        existing = [
            line.strip().lower()
            for line in self._domains.toPlainText().splitlines()
            if line.strip()
        ]
        merged = list(existing)
        seen = set(existing)
        for domain in incoming:
            key = str(domain).strip().lower()
            if key and key not in seen:
                seen.add(key)
                merged.append(key)
        return merged

    # ------------------------------------------------------------------
    def _on_accept(self) -> None:
        if not self.name.strip():
            self._hint.setText("Укажите название профиля")
            return
        if not self.processes and not self.domains:
            self._hint.setText("Укажите хотя бы один процесс или домен")
            return
        self.accept()

    # ------------------------------------------------------------------
    @property
    def name(self) -> str:
        return self._name.text().strip()

    @property
    def processes(self) -> list[str]:
        return [item.strip() for item in self._processes.text().split(",") if item.strip()]

    @property
    def domains(self) -> list[str]:
        result: list[str] = []
        for line in self._domains.toPlainText().splitlines():
            for item in line.split(","):
                value = item.strip().lower()
                if value and value not in result:
                    result.append(value)
        return result

    @property
    def active_engine(self) -> str:
        return str(self._engine.currentData() or ENGINE_ZAPRET)

    @property
    def strategy_args(self) -> list[str]:
        return self._strategy.text().split()

    @property
    def hybrid_mode(self) -> bool:
        return self._hybrid_check.isChecked()

    def result_data(self) -> dict:
        """Изменения формы для :meth:`ProfileStore.update`."""
        return {
            "name": self.name,
            "processes": self.processes,
            "domains": self.domains,
            "active_engine": self.active_engine,
            "strategy_args": self.strategy_args,
            "hybrid_mode": self.hybrid_mode,
        }


def _safe_emit(dialog: QWidget, signal, *args) -> None:
    """Эмиссия сигнала из фонового потока с защитой от закрытого диалога.

    Если диалог уже уничтожен (``shiboken6.isValid`` — False) или сигнал
    бросает ``RuntimeError``, фоновый поток не падает.
    """
    try:
        if shiboken6.isValid(dialog):
            signal.emit(*args)
    except RuntimeError:
        log.debug("Диалог уже закрыт — сигнал не отправлен")


# ----------------------------------------------------------------------
# Фирменный логотип DPN: буква «D» в стиле Magnitude Dark
# ----------------------------------------------------------------------
#: Все размеры для multi-size ``assets/dpn.ico``.
DPN_ICON_SIZES: tuple[int, ...] = (16, 24, 32, 48, 64, 128, 256)


def _paint_dpn_pixmap(size: int) -> QPixmap:
    """Рисует фирменную иконку DPN заданного размера.

    Дизайн: тёмный скруглённый квадрат ``#0B0D11`` с тонкой светящейся
    бело-голубой рамкой (градиент ``#BAE6FD`` → ``#3B82F6``), внутри —
    стилизованная геометрическая буква **D** в виде технологичного щита/
    контура с вертикальной световой гранью слева и градиентной заливкой
    от ледяного белого ``#F0F9FF`` через ``#60A5FA`` к ``#2563EB``.
    """
    pixmap = QPixmap(size, size)
    pixmap.fill(QColor(0, 0, 0, 0))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing, True)

    s = size / 256.0  # масштаб от эталонной сетки 256×256

    # 1. Тёмный скруглённый квадрат #0B0D11.
    rect = QRectF(8 * s, 8 * s, 240 * s, 240 * s)
    radius = 52 * s
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor("#0B0D11"))
    painter.drawRoundedRect(rect, radius, radius)

    # 2. Тонкая светящаяся бело-голубая рамка #BAE6FD -> #3B82F6.
    border_pen = QPen(QColor("#BAE6FD"), max(2.0 * s, 1.0))
    border_pen.setCosmetic(False)
    painter.setPen(border_pen)
    painter.setBrush(Qt.NoBrush)
    painter.drawRoundedRect(rect, radius, radius)

    # 3. Буква D — технологичный щит/контур с вертикальной световой гранью.
    #    Внешний контур: вертикальная левая грань + скруглённый правый край.
    d_path = QPainterPath()
    left = 78 * s
    top = 56 * s
    right = 196 * s
    bottom = 200 * s
    d_path.moveTo(left, top)
    d_path.lineTo(128 * s, top)
    d_path.cubicTo(176 * s, top, right, 92 * s, right, 128 * s)
    d_path.cubicTo(right, 164 * s, 176 * s, bottom, 128 * s, bottom)
    d_path.lineTo(left, bottom)
    d_path.closeSubpath()

    # Внутренний вырез (делает букву D полой).
    hole = QPainterPath()
    hole.addRoundedRect(QRectF(104 * s, 82 * s, 66 * s, 92 * s), 26 * s, 26 * s)
    d_path = d_path.subtracted(hole)

    # Градиентная заливка: ледяной белый -> голубой -> индиго.
    fill = QLinearGradient(QPointF(left, top), QPointF(right, bottom))
    fill.setColorAt(0.0, QColor("#F0F9FF"))
    fill.setColorAt(0.5, QColor("#60A5FA"))
    fill.setColorAt(1.0, QColor("#2563EB"))
    painter.setPen(Qt.NoPen)
    painter.setBrush(fill)
    painter.drawPath(d_path)

    # 4. Вертикальная световая грань слева буквы D.
    painter.setBrush(QColor("#F0F9FF"))
    painter.drawRoundedRect(QRectF(78 * s, 56 * s, 14 * s, 144 * s), 7 * s, 7 * s)

    painter.end()
    return pixmap


def create_dpn_icon(size: int = 256) -> QIcon:
    """Фирменная иконка приложения DPN (буква «D» в стиле Magnitude Dark).

    Возвращает :class:`QIcon` со всеми стандартными размерами
    (16, 24, 32, 48, 64, 128, 256 px) — подходит и для главного окна,
    и для системного трея, и для ``--icon`` при сборке PyInstaller.
    """
    icon = QIcon()
    for icon_size in DPN_ICON_SIZES:
        icon.addPixmap(_paint_dpn_pixmap(icon_size))
    # Одиночный размер тоже добавляем (для нестандартных DPI).
    if size not in DPN_ICON_SIZES:
        icon.addPixmap(_paint_dpn_pixmap(size))
    return icon


def save_dpn_icon(path: Path | str | None = None) -> Path:
    """Сохраняет ``assets/dpn.ico`` со всеми размерами 16–256 px.

    Возвращает путь к созданному файлу. Используется ``build.bat``
    (через ``scripts/write_build_bat.py``) перед сборкой PyInstaller.
    """
    if path is None:
        path = Path(__file__).resolve().parent.parent / "assets" / "dpn.ico"
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pixmap = _paint_dpn_pixmap(max(DPN_ICON_SIZES))
    if not pixmap.save(str(path), "ICO"):
        raise OSError(f"Не удалось сохранить иконку: {path}")
    return path


class ServiceIconWidget(QWidget):
    """Фирменная векторная иконка сервиса 34×34 px (скруглённый квадрат 9 px).

    Рисуется через :class:`QPainter` по ``profile.id`` / ``profile.name`` —
    никаких внешних файлов картинок в сборке не нужно:

    * ``discord`` — фиолетовый ``#5865F2`` с белой эмблемой геймпада;
    * ``youtube`` — красный ``#DC2626`` с белым треугольником Play;
    * ``telegram`` — голубой ``#0284C7`` с белым бумажным самолётиком;
    * ``rutracker`` — оранжево-синий бейдж со стрелкой-магнитом;
    * ``alecaframe`` — бирюзовый ``#0D9488`` с геометрическим ромбом;
    * ``little_genius`` — изумрудный ``#059669`` с кристаллом-искрой;
    * ``gemini`` — сине-фиолетовый ``#4F46E5`` с четырёхконечной звездой;
    * прочие пользовательские карточки — графит ``#1E293B`` со щитом и
      первой буквой названия.
    """

    SIZE = 34
    RADIUS = 9

    #: id/names профиля → (верхний цвет фона, нижний цвет фона).
    PALETTES: dict[str, tuple[str, str]] = {
        "discord": ("#5865F2", "#4752C4"),
        "youtube": ("#DC2626", "#B91C1C"),
        "telegram": ("#0284C7", "#0369A1"),
        "rutracker": ("#F97316", "#1D4ED8"),
        "alecaframe": ("#0D9488", "#0E7490"),
        "little_genius": ("#059669", "#B45309"),
        "gemini": ("#4F46E5", "#7C3AED"),
    }
    #: Графитовый фон для пользовательских карточек.
    FALLBACK_PALETTE = ("#1E293B", "#0F172A")

    def __init__(self, profile: Profile, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._profile = profile
        self.setFixedSize(self.SIZE, self.SIZE)
        self.setAccessibleName(f"Иконка сервиса {profile.name or profile.id}")
        self.setToolTip(profile.name or profile.id)

    # ------------------------------------------------------------------
    @property
    def service_key(self) -> str:
        """Ключ палитры/эмблемы: ``profile.id`` либо нормализованное имя."""
        return _service_key(self._profile)

    def set_profile(self, profile: Profile) -> None:
        """Меняет профиль (иконка перерисовывается)."""
        self._profile = profile
        self.setToolTip(profile.name or profile.id)
        self.update()

    # ------------------------------------------------------------------
    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802 - сигнатура Qt
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setPen(Qt.NoPen)

        rect = QRectF(0.5, 0.5, self.SIZE - 1.0, self.SIZE - 1.0)
        top, bottom = self.PALETTES.get(self.service_key, self.FALLBACK_PALETTE)
        gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
        gradient.setColorAt(0.0, QColor(top))
        gradient.setColorAt(1.0, QColor(bottom))
        painter.setBrush(gradient)
        painter.drawRoundedRect(rect, self.RADIUS, self.RADIUS)

        # Тонкая светлая кромка — карточка читается на графитовом фоне.
        painter.setBrush(Qt.NoBrush)
        painter.setPen(QPen(QColor(255, 255, 255, 38), 1.0))
        painter.drawRoundedRect(rect, self.RADIUS, self.RADIUS)

        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor("#FFFFFF"))
        key = self.service_key
        if key == "discord":
            self._paint_gamepad(painter)
        elif key == "youtube":
            self._paint_play(painter)
        elif key == "telegram":
            self._paint_paper_plane(painter)
        elif key == "rutracker":
            self._paint_magnet(painter)
        elif key == "alecaframe":
            self._paint_diamond(painter)
        elif key == "little_genius":
            self._paint_crystal(painter)
        elif key == "gemini":
            self._paint_star(painter)
        else:
            self._paint_shield(painter)
        painter.end()

    # ------------------------------------------------------------------
    # Эмблемы (координаты в системе 34×34)
    # ------------------------------------------------------------------
    def _paint_gamepad(self, painter: QPainter) -> None:
        """Discord: белый силуэт геймпада (корпус + две ручки + крестовина)."""
        painter.setBrush(QColor("#FFFFFF"))
        # Корпус и «ручки» — единый силуэт контроллера.
        painter.drawRoundedRect(QRectF(5.0, 11.0, 24.0, 11.0), 5.5, 5.5)
        painter.drawEllipse(QRectF(5.0, 14.0, 9.0, 11.0))
        painter.drawEllipse(QRectF(20.0, 14.0, 9.0, 11.0))
        # Вырезы в цвете фона: крестовина слева, две кнопки справа.
        painter.setBrush(QColor("#4752C4"))
        painter.drawRect(QRectF(8.4, 16.6, 6.2, 2.0))
        painter.drawRect(QRectF(10.5, 14.5, 2.0, 6.2))
        painter.drawEllipse(QRectF(21.4, 15.4, 2.8, 2.8))
        painter.drawEllipse(QRectF(24.6, 18.6, 2.8, 2.8))

    def _paint_play(self, painter: QPainter) -> None:
        """YouTube: белый треугольник Play."""
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawPolygon(QPolygonF([
            QPointF(13.0, 10.0), QPointF(13.0, 24.0), QPointF(25.0, 17.0),
        ]))

    def _paint_paper_plane(self, painter: QPainter) -> None:
        """Telegram: белый бумажный самолётик."""
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawPolygon(QPolygonF([
            QPointF(5.5, 17.2), QPointF(28.5, 8.0), QPointF(24.0, 26.5),
            QPointF(17.6, 21.4), QPointF(14.4, 25.0), QPointF(13.4, 18.6),
        ]))
        # Тень под крылом — читаемость эмблемы.
        painter.setBrush(QColor("#0369A1"))
        painter.drawPolygon(QPolygonF([
            QPointF(13.4, 18.6), QPointF(24.0, 26.5), QPointF(17.6, 21.4),
        ]))

    def _paint_magnet(self, painter: QPainter) -> None:
        """RuTracker: подкова-магнит (белая дуга + разноцветные полюса)."""
        painter.setBrush(Qt.NoBrush)
        pen = QPen(QColor("#FFFFFF"), 3.4)
        pen.setCapStyle(Qt.FlatCap)
        painter.setPen(pen)
        # Верхняя половина подковы: концы дуги — на линии y=18.
        painter.drawArc(QRectF(8.0, 9.0, 18.0, 18.0), 0 * 16, 180 * 16)
        # Полюса ( ножки подковы ): левый — оранжевый, правый — синий.
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor("#FDBA74"))
        painter.drawRect(QRectF(8.0, 17.5, 3.4, 7.5))
        painter.setBrush(QColor("#93C5FD"))
        painter.drawRect(QRectF(22.6, 17.5, 3.4, 7.5))

    def _paint_diamond(self, painter: QPainter) -> None:
        """AlecaFrame: геометрический ромб в рамке."""
        painter.setBrush(Qt.NoBrush)
        pen = QPen(QColor("#FFFFFF"), 1.8)
        pen.setJoinStyle(Qt.RoundJoin)
        painter.setPen(pen)
        painter.drawPolygon(QPolygonF([
            QPointF(17.0, 7.5), QPointF(26.5, 17.0),
            QPointF(17.0, 26.5), QPointF(7.5, 17.0),
        ]))
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawPolygon(QPolygonF([
            QPointF(17.0, 12.5), QPointF(21.5, 17.0),
            QPointF(17.0, 21.5), QPointF(12.5, 17.0),
        ]))

    def _paint_crystal(self, painter: QPainter) -> None:
        """Little Genius: кристалл-искра (гранёный ромб с бликом)."""
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawPolygon(QPolygonF([
            QPointF(17.0, 6.5), QPointF(24.0, 15.0), QPointF(17.0, 27.5),
            QPointF(10.0, 15.0),
        ]))
        painter.setBrush(QColor("#059669"))
        painter.drawPolygon(QPolygonF([
            QPointF(17.0, 6.5), QPointF(24.0, 15.0), QPointF(17.0, 15.0),
        ]))
        # Искра сверху.
        painter.setBrush(QColor("#FDE68A"))
        painter.drawPolygon(QPolygonF([
            QPointF(26.0, 5.5), QPointF(27.6, 9.4), QPointF(31.5, 11.0),
            QPointF(27.6, 12.6), QPointF(26.0, 16.5), QPointF(24.4, 12.6),
            QPointF(20.5, 11.0), QPointF(24.4, 9.4),
        ]))

    def _paint_star(self, painter: QPainter) -> None:
        """Gemini: четырёхконечная звезда."""
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawPolygon(QPolygonF([
            QPointF(17.0, 6.0), QPointF(20.0, 14.0), QPointF(28.0, 17.0),
            QPointF(20.0, 20.0), QPointF(17.0, 28.0), QPointF(14.0, 20.0),
            QPointF(6.0, 17.0), QPointF(14.0, 14.0),
        ]))

    def _paint_shield(self, painter: QPainter) -> None:
        """Прочие профили: светлый щит с первой буквой названия."""
        painter.setBrush(QColor("#E2E8F0"))
        painter.drawPolygon(QPolygonF([
            QPointF(17.0, 7.0), QPointF(25.5, 10.5), QPointF(25.5, 18.0),
            QPointF(17.0, 27.0), QPointF(8.5, 18.0), QPointF(8.5, 10.5),
        ]))
        letter = (self._profile.name or "?").strip()
        glyph = letter[0].upper() if letter else "?"
        painter.setPen(QPen(QColor("#1E293B")))
        font = painter.font()
        font.setPixelSize(11)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(QRectF(8.5, 9.5, 17.0, 14.0), Qt.AlignCenter, glyph)


def _service_key(profile: Profile) -> str:
    """Ключ эмблемы: ``profile.id``, иначе подстрока по названию сервиса."""
    profile_id = (getattr(profile, "id", "") or "").strip().lower()
    if profile_id in ServiceIconWidget.PALETTES:
        return profile_id
    name = (getattr(profile, "name", "") or "").lower()
    for key in ServiceIconWidget.PALETTES:
        if key.replace("_", " ") in name or key in name.replace(" ", ""):
            return key
    return profile_id


class PowerPillButton(QPushButton):
    """Единая кнопка питания: капсула 74×30px с надписью ВКЛ/ВЫКЛ.

    Три состояния:

    * ``off`` — тёмная капсула, серая обводка, «ВЫКЛ»;
    * ``pending`` — вращающаяся ледяная коническая обводка
      (:class:`QConicalGradient` + :class:`QTimer`): профиль включён и
      ждёт подтверждения от движка;
    * ``active`` — ровная ледяная обводка с мягким свечением, «ВКЛ».

    Клик переключает состояние и эмитит :attr:`toggled`; за сохранение
    состояния в хранилище отвечает MainWindow.
    """

    toggled = Signal(bool)

    WIDTH = 74
    HEIGHT = 30
    RADIUS = 15

    STATE_OFF = "off"
    STATE_PENDING = "pending"
    STATE_ACTIVE = "active"

    #: Таймер вращения: кадр 30 мс, шаг 6° — полный оборот за 3 секунды.
    TICK_MS = 30
    TICK_STEP_DEG = 6.0

    #: (фон, обводка, текст) для каждого состояния.
    PALETTE = {
        STATE_OFF: ("#161B26", "#2B3447", "#8B98B0"),
        STATE_PENDING: ("#151D2B", "#263248", "#CBE7FF"),
        STATE_ACTIVE: ("#1A2639", "#CBE7FF", "#E0F2FE"),
    }

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PowerPill")
        self.setFixedSize(self.WIDTH, self.HEIGHT)
        self.setCursor(Qt.PointingHandCursor)
        self._state = self.STATE_OFF
        self._angle = 0.0
        self._timer = QTimer(self)
        self._timer.setInterval(self.TICK_MS)
        self._timer.timeout.connect(self._on_tick)
        self.clicked.connect(self._on_clicked)

    # ------------------------------------------------------------------
    # Состояние
    # ------------------------------------------------------------------
    def state(self) -> str:
        return self._state

    def setState(self, state: str) -> None:
        """Переключает состояние; ``pending`` запускает вращение обводки."""
        if state not in self.PALETTE:
            raise ValueError(f"неизвестное состояние кнопки: {state!r}")
        self._state = state
        if state == self.STATE_PENDING:
            if not self._timer.isActive():
                self._timer.start()
        else:
            self._timer.stop()
        self.update()

    def isChecked(self) -> bool:
        """Профиль включён (любое состояние, отличное от ``off``)."""
        return self._state != self.STATE_OFF

    def setChecked(self, checked: bool) -> None:
        """``True`` → ``pending`` (вращение до подтверждения движком),
        ``False`` → ``off``."""
        self.setState(self.STATE_PENDING if checked else self.STATE_OFF)

    def _on_clicked(self) -> None:
        if not self.isEnabled():
            return
        self.setChecked(not self.isChecked())
        self.toggled.emit(self.isChecked())

    def _on_tick(self) -> None:
        self._angle = (self._angle + self.TICK_STEP_DEG) % 360.0
        self.update()

    # ------------------------------------------------------------------
    # Отрисовка
    # ------------------------------------------------------------------
    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect().adjusted(1, 1, -1, -1)
        radius = self.RADIUS - 1

        bg, border, text = self.PALETTE[self._state]
        if not self.isEnabled():
            # Приглушённая палитра: кнопка заблокирована (set_busy).
            bg, border, text = "#12151D", "#232A3A", "#5A6478"

        # Капсула: фон.
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(bg))
        painter.drawRoundedRect(rect, radius, radius)

        # Обводка по состоянию.
        if self._state == self.STATE_PENDING and self.isEnabled():
            # Вращающаяся ледяная коническая обводка: QConicalGradient —
            # подкласс QBrush, QPen принимает его напрямую.
            gradient = QConicalGradient(rect.center(), -self._angle)
            gradient.setColorAt(0.0, QColor("#E0F2FE"))
            gradient.setColorAt(0.12, QColor("#CBE7FF"))
            gradient.setColorAt(0.30, QColor("#60A5FA"))
            gradient.setColorAt(0.55, QColor("#263248"))
            gradient.setColorAt(1.0, QColor("#E0F2FE"))
            painter.setPen(QPen(gradient, 2.0))
        elif self._state == self.STATE_ACTIVE and self.isEnabled():
            # Мягкое ледяное свечение + ровная обводка.
            painter.setPen(QPen(QColor(203, 231, 255, 70), 4.0))
            painter.setBrush(Qt.NoBrush)
            painter.drawRoundedRect(rect, radius, radius)
            painter.setPen(QPen(QColor("#CBE7FF"), 1.5))
        else:
            painter.setPen(QPen(QColor(border), 1.0))
        painter.setBrush(Qt.NoBrush)
        painter.drawRoundedRect(rect, radius, radius)

        # Надпись ВКЛ/ВЫКЛ.
        font = QFont()
        font.setBold(True)
        font.setPixelSize(11)
        painter.setFont(font)
        painter.setPen(QColor(text))
        painter.drawText(rect, Qt.AlignCenter, "ВКЛ" if self.isChecked() else "ВЫКЛ")


class AppCard(QFrame):
    """Карточка профиля: название, привязки, движок, тумблер, калибровка.

    Карточка не мутирует профиль сама — все изменения идут через сигналы,
    а хранилище обновляет MainWindow.
    """

    toggled = Signal(str, bool)      # profile_id, enabled
    calibrate = Signal(str)          # profile_id
    deep_calibrate = Signal(str)     # profile_id (Этап 4Б-2: глубокая калибровка)
    delete_requested = Signal(str)   # profile_id
    edit_requested = Signal(str)     # profile_id (кнопка «Настроить»)

    def __init__(self, profile: Profile, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._profile = profile
        self.setObjectName("AppCard")
        # ВАЖНО: динамическое свойство НЕ может называться ``enabled`` —
        # это встроенное свойство QWidget, и setProperty("enabled", False)
        # отключало бы всю карточку целиком (тумблер и кнопки становились
        # неактивными). Используем отдельное имя ``cardEnabled``.
        self.setProperty("cardEnabled", profile.enabled)

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(8)

        header = QHBoxLayout()
        header.setSpacing(10)
        # Фирменная векторная иконка сервиса (34×34) вместо простыни доменов.
        self._icon = ServiceIconWidget(profile, self)
        self._title = QLabel(profile.name, self)
        self._title.setObjectName("CardTitle")
        # Бейдж движка: если hybrid_mode=True, показываем "ByeDPI + Zapret".
        if profile.hybrid_mode:
            engine_label = "ByeDPI + Zapret"
        else:
            engine_label = ENGINE_LABELS.get(profile.active_engine, profile.active_engine)
        self._engine_badge = QLabel(engine_label, self)
        self._engine_badge.setObjectName("CardBadge")
        # Единая кнопка питания: капсула ВКЛ/ВЫКЛ с вращающейся ледяной
        # обводкой в состоянии ожидания подтверждения движком.
        self._toggle = PowerPillButton(self)
        self._toggle.setToolTip("Включить/выключить профиль")
        self._toggle.toggled.connect(self._on_toggled)
        header.addWidget(self._icon, 0, Qt.AlignTop)
        header.addWidget(self._title, 1)
        header.addWidget(self._engine_badge, 0, Qt.AlignTop)
        header.addWidget(self._toggle, 0, Qt.AlignTop)
        root.addLayout(header)

        # Начальное состояние из хранилища: включённый профиль считается
        # подтверждённым (движок стартует по состоянию store), поэтому
        # обводка ровная; вращение появляется только после клика
        # пользователя — до подтверждения перезапуском движка.
        self._toggle.setChecked(profile.enabled)
        if profile.enabled:
            self._toggle.setState(PowerPillButton.STATE_ACTIVE)

        # Лицевая сторона карточки чистая: список доменов больше не выводится
        # простынёй — он редактируется в ProfileSettingsDialog («Настроить»).
        # Остался только компактный статус работы/калибровки.
        self._status = QLabel("", self)
        self._status.setObjectName("CardMeta")
        self._status.setWordWrap(True)
        self._status.setVisible(False)
        root.addWidget(self._status)

        # Кнопки действий разбиты на два ряда (регресс вёрстки: одна длинная
        # строка из 4 кнопок раздувала минимальную ширину карточки, и правая
        # колонка уезжала за край окна). Ряд 1: Калибровка + Глубокая
        # калибровка; ряд 2: Настроить + Удалить.
        actions_box = QVBoxLayout()
        actions_box.setSpacing(8)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self._calibrate_btn = QPushButton("Калибровка", self)
        # Главная акцентная кнопка карточки — чистый индиго Magnitude Dark.
        self._calibrate_btn.setObjectName("Primary")
        self._calibrate_btn.setCursor(Qt.PointingHandCursor)
        self._calibrate_btn.setToolTip(
            "Быстрая калибровка: проверка сохранённой стратегии на 3–5 "
            "разнотипных контрольных URL, при неудаче — каскад zapret/ByeDPI/sing-box"
        )
        self._calibrate_btn.clicked.connect(lambda: self.calibrate.emit(self._profile.id))
        # Этап 4Б-2: отдельная кнопка глубокой калибровки рядом с обычной.
        # Короткая подпись — длинная «Глубокая калибровка» (242px) раздувала
        # минимальную ширину карточки выше 390px, и две колонки не вставали
        # в окно 860px. Полное описание — в тултипе.
        self._deep_calibrate_btn = QPushButton("Глубокая", self)
        self._deep_calibrate_btn.setObjectName("Ghost")
        self._deep_calibrate_btn.setCursor(Qt.PointingHandCursor)
        self._deep_calibrate_btn.setToolTip(
            "Глубокая калибровка: отбор живых доменов профиля и проверка "
            "стратегий по каждому живому домену"
        )
        self._deep_calibrate_btn.clicked.connect(
            lambda: self.deep_calibrate.emit(self._profile.id)
        )
        row1.addWidget(self._calibrate_btn)
        row1.addWidget(self._deep_calibrate_btn)
        row1.addStretch(1)

        row2 = QHBoxLayout()
        row2.setSpacing(8)
        # Кнопка «Настроить»: ручное редактирование профиля (название,
        # привязки, движок обхода, стратегия) без запуска калибровки.
        self._edit_btn = QPushButton("Настроить", self)
        self._edit_btn.setObjectName("SecondaryButton")
        self._edit_btn.setCursor(Qt.PointingHandCursor)
        self._edit_btn.setToolTip(
            "Изменить название, процессы, домены, движок обхода и стратегию "
            "профиля вручную"
        )
        self._edit_btn.clicked.connect(lambda: self.edit_requested.emit(self.profile_id))
        self._delete_btn = QPushButton("Удалить", self)
        self._delete_btn.setObjectName("Danger")
        self._delete_btn.setCursor(Qt.PointingHandCursor)
        self._delete_btn.clicked.connect(lambda: self.delete_requested.emit(self._profile.id))
        row2.addWidget(self._edit_btn)
        row2.addStretch(1)
        row2.addWidget(self._delete_btn)

        actions_box.addLayout(row1)
        actions_box.addLayout(row2)
        root.addLayout(actions_box)

        self._sync_style()

    # ------------------------------------------------------------------
    @property
    def profile(self) -> Profile:
        return self._profile

    @property
    def profile_id(self) -> str:
        """ID профиля — по нему сигналы карточки связываются со слотами окна."""
        return self._profile.id

    def _on_toggled(self, checked: bool) -> None:
        # Состояние меняет ProfileStore через MainWindow; карточка лишь
        # обновляет оформление и сообщает о намерении пользователя.
        self.setProperty("cardEnabled", checked)
        # Клик пользователя — состояние «ожидание»: вращающаяся обводка,
        # пока движок не подтвердит запуск (_on_engine_done → confirm_engine).
        self._toggle.setState(
            PowerPillButton.STATE_PENDING if checked else PowerPillButton.STATE_OFF
        )
        self._sync_style()
        self.toggled.emit(self._profile.id, checked)

    def _sync_style(self) -> None:
        self.style().unpolish(self)
        self.style().polish(self)
        for child in self.findChildren(QLabel):
            child.style().unpolish(child)
            child.style().polish(child)
        self._apply_active_state(bool(self.property("cardEnabled")))

    def _apply_active_state(self, active: bool) -> None:
        """Полная ледяная обводка активной карточки + мягкое свечение.

        При ``active=True`` навешивает :class:`QGraphicsDropShadowEffect`
        с бело-голубым цветом ``QColor(135, 206, 255, 130)`` (blurRadius=22,
        смещения 0/0) — карточка красиво светится по всему периметру в
        стиле Magnitude Dark. При ``active=False`` эффект отключается.
        """
        if active:
            glow = QGraphicsDropShadowEffect(self)
            glow.setColor(QColor(135, 206, 255, 130))
            glow.setBlurRadius(22)
            glow.setXOffset(0)
            glow.setYOffset(0)
            self.setGraphicsEffect(glow)
        else:
            self.setGraphicsEffect(None)

    def set_active(self, active: bool) -> None:
        """Публичный вход: включает/выключает активное состояние карточки."""
        self.setProperty("cardEnabled", active)
        self._sync_style()

    def set_enabled(self, enabled: bool) -> None:
        """Синхронизирует состояние из хранилища без эмиссии сигнала."""
        self._toggle.blockSignals(True)
        self._toggle.setChecked(enabled)
        self._toggle.blockSignals(False)
        # Синхронизация из хранилища — подтверждённое состояние:
        # включённый профиль получает ровную обводку без вращения.
        self._toggle.setState(
            PowerPillButton.STATE_ACTIVE if enabled else PowerPillButton.STATE_OFF
        )
        self.setProperty("cardEnabled", enabled)
        self._sync_style()

    def confirm_engine(self, running: bool, enabled: bool | None = None) -> None:
        """Подтверждение состояния движком: вызывается MainWindow после
        запуска/остановки движка.

        Включённый профиль + запущенный движок → ровная обводка «ВКЛ»
        (вращение прекращается); выключенный профиль → «ВЫКЛ».
        ``enabled`` — свежее состояние из хранилища (профиль карточки может
        устареть); без него берётся профиль карточки.
        """
        if enabled is None:
            enabled = self._profile.enabled
        if not enabled:
            self._toggle.setState(PowerPillButton.STATE_OFF)
        elif running:
            self._toggle.setState(PowerPillButton.STATE_ACTIVE)
        # Включён, но движок не подтверждён — состояние не трогаем
        # (остаётся вращение «ожидания»).

    def set_engine(self, engine: str) -> None:
        """Обновляет бейдж движка, учитывая гибридный режим."""
        # Если у профиля hybrid_mode=True, показываем "ByeDPI + Zapret".
        if self._profile.hybrid_mode:
            self._engine_badge.setText("ByeDPI + Zapret")
        else:
            self._engine_badge.setText(ENGINE_LABELS.get(engine, engine))
        self._sync_style()

    def set_calibration_status(self, text: str) -> None:
        """Показывает этап калибровки прямо на карточке."""
        self._status.setText(text)
        self._status.setVisible(bool(text))
        self._sync_style()

    def set_busy(self, busy: bool) -> None:
        # Обе кнопки калибровки блокируются на время работы калибратора.
        self._calibrate_btn.setEnabled(not busy)
        self._deep_calibrate_btn.setEnabled(not busy)
        self._toggle.setEnabled(not busy)

    def set_calibrating(self, calibrating: bool, text: str = "Подготовка к калибровке…") -> None:
        """Включает/выключает режим калибровки и показывает статус на карточке.

        При вызове ``set_calibrating(True, text)`` статус-лейбл сразу становится
        видимым и отображает переданный текст, даже до прихода первого сигнала
        из фонового потока.
        """
        self.set_busy(calibrating)
        if calibrating:
            self.set_calibration_status(text)
        else:
            self.set_calibration_status("")


class AddAppDialog(QDialog):
    """Модальное окно добавления профиля: название, .exe, домены.

    Этап 4Б-1: блок «Импорт из базы сервисов v2fly (опционально)» —
    редактируемый ``QComboBox`` с автодополнением (:class:`QCompleter`,
    ``MatchContains`` + ``CaseInsensitive``) по индексу
    v2fly/domain-list-community. Кнопка «Подтянуть домены» (и автозагрузка
    при выборе пункта из списка) запускает загрузку доменов сервиса в
    фоновом потоке (``QThreadPool``) и заполняет поле «Домены»; если
    название приложения ещё пустое — подставляет имя сервиса.
    """

    #: Полный индекс сервисов v2fly, загруженный в фоновом потоке.
    v2fly_index_ready = Signal(list)
    #: Результат загрузки доменов сервиса: (сервис, домены, ошибка).
    v2fly_domains_ready = Signal(str, list, str)

    def __init__(self, parent: QWidget | None = None, proxy_url: str = "") -> None:
        super().__init__(parent)
        self.setWindowTitle("Новое приложение")
        self.setModal(True)
        self.setMinimumWidth(420)
        self._proxy_url = (proxy_url or "").strip()
        self._v2fly_busy = False

        # Сигналы из фоновых потоков безопаснее invokeMethod: PySide6 сам
        # маршалит вызов в поток интерфейса (queued connection).
        self.v2fly_index_ready.connect(self._on_v2fly_index)
        self.v2fly_domains_ready.connect(self._on_v2fly_domains)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        layout.addLayout(self._build_v2fly_block())

        form = QFormLayout()
        form.setSpacing(10)
        form.setLabelAlignment(Qt.AlignLeft)

        self._name = QLineEdit()
        self._name.setPlaceholderText("Например: Netflix")
        self._processes = QLineEdit()
        self._processes.setPlaceholderText("Netflix.exe, NetflixLauncher.exe")
        self._domains = QLineEdit()
        self._domains.setPlaceholderText("netflix.com, nflxvideo.net")

        for label_text, widget in (
            ("Название", self._name),
            ("Процессы (.exe через запятую)", self._processes),
            ("Домены (через запятую)", self._domains),
        ):
            label = QLabel(label_text)
            label.setObjectName("FieldLabel")
            form.addRow(label, widget)

        layout.addLayout(form)

        self._hint = QLabel("Нужно заполнить хотя бы название и один домен или процесс.")
        self._hint.setObjectName("FieldLabel")
        self._hint.setWordWrap(True)
        layout.addWidget(self._hint)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, self)
        buttons.button(QDialogButtonBox.Ok).setObjectName("Primary")
        buttons.button(QDialogButtonBox.Ok).setText("Добавить")
        buttons.button(QDialogButtonBox.Cancel).setObjectName("Ghost")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    # ------------------------------------------------------------------
    # Этап 4Б-1: импорт из базы сервисов v2fly
    # ------------------------------------------------------------------
    def _build_v2fly_block(self) -> QVBoxLayout:
        """Блок «Импорт из базы сервисов v2fly (опционально)»."""
        block = QVBoxLayout()
        block.setSpacing(6)

        title = QLabel("Импорт из базы сервисов v2fly (опционально)")
        title.setObjectName("FieldLabel")
        block.addWidget(title)

        row = QHBoxLayout()
        row.setSpacing(8)
        self._v2fly_combo = QComboBox(self)
        self._v2fly_combo.setEditable(True)
        self._v2fly_combo.setInsertPolicy(QComboBox.NoInsert)
        self._v2fly_combo.setPlaceholderText("Имя сервиса: netflix, chatgpt, …")
        completer = QCompleter(self._v2fly_combo)
        completer.setFilterMode(Qt.MatchContains)
        completer.setCaseSensitivity(Qt.CaseInsensitive)
        self._v2fly_combo.setCompleter(completer)
        # Автозагрузка при выборе пункта из списка и при Enter в поле.
        self._v2fly_combo.activated.connect(self._on_v2fly_fetch)
        line_edit = self._v2fly_combo.lineEdit()
        if line_edit is not None:
            line_edit.returnPressed.connect(self._on_v2fly_fetch)

        self._v2fly_fetch_btn = QPushButton("Подтянуть домены", self)
        self._v2fly_fetch_btn.setObjectName("Ghost")
        self._v2fly_fetch_btn.setCursor(Qt.PointingHandCursor)
        self._v2fly_fetch_btn.setToolTip(
            "Скачать список доменов сервиса из v2fly/domain-list-community"
        )
        self._v2fly_fetch_btn.clicked.connect(self._on_v2fly_fetch)

        row.addWidget(self._v2fly_combo, 1)
        row.addWidget(self._v2fly_fetch_btn)
        block.addLayout(row)

        self._v2fly_status = QLabel("", self)
        self._v2fly_status.setObjectName("FieldLabel")
        self._v2fly_status.setWordWrap(True)
        block.addWidget(self._v2fly_status)

        # Стартовый список — из кэша или встроенный список популярных
        # сервисов; полный индекс догружается в фоне, чтобы не блокировать
        # открытие диалога.
        self._set_v2fly_items(read_v2fly_index_cache() or list(POPULAR_V2FLY_SERVICES))
        QThreadPool.globalInstance().start(self._load_v2fly_index)

        return block

    def _set_v2fly_items(self, names: list[str]) -> None:
        """Заменяет список комбо, сохраняя уже введённый пользователем текст."""
        current = self._v2fly_combo.currentText().strip()
        self._v2fly_combo.blockSignals(True)
        self._v2fly_combo.clear()
        self._v2fly_combo.addItems(sorted(set(names)))
        if current:
            self._v2fly_combo.setEditText(current)
        self._v2fly_combo.blockSignals(False)
        completer = self._v2fly_combo.completer()
        if completer is not None:
            completer.setModel(self._v2fly_combo.model())

    def _load_v2fly_index(self) -> None:
        """Фоновая задача: полный индекс сервисов v2fly (без блокировки UI)."""
        try:
            names = fetch_v2fly_index(self._proxy_url or None)
        except Exception as exc:  # noqa: BLE001 - не роняем диалог
            log.warning("Индекс v2fly не загружен: %s", exc)
            names = []
        _safe_emit(self, self.v2fly_index_ready, list(names))

    @Slot(list)
    def _on_v2fly_index(self, names: list) -> None:
        if names:
            self._set_v2fly_items([str(name) for name in names])

    @Slot()
    def _on_v2fly_fetch(self) -> None:
        """Загружает домены выбранного сервиса в фоновом потоке."""
        service = self._v2fly_combo.currentText().strip()
        if not service or self._v2fly_busy:
            return
        self._v2fly_busy = True
        self._v2fly_fetch_btn.setEnabled(False)
        self._v2fly_status.setText(f"Загружаю домены «{service}»…")

        def task() -> None:
            try:
                domains = fetch_v2fly_service_domains(service, self._proxy_url or None)
                error = ""
            except Exception as exc:  # noqa: BLE001 - не роняем диалог
                domains, error = [], str(exc)
            _safe_emit(self, self.v2fly_domains_ready, service, list(domains), error)

        QThreadPool.globalInstance().start(task)

    @Slot(str, list, str)
    def _on_v2fly_domains(self, service: str, domains: list, error: str) -> None:
        """Результат фоновой загрузки доменов — в поля формы и статус.

        Если пользователь уже ввёл домены вручную, новые домены из v2fly
        объединяются с ними (порядок сохраняется, дубликаты отбрасываются),
        а не затирают ввод молча.
        """
        self._v2fly_busy = False
        self._v2fly_fetch_btn.setEnabled(True)
        if error or not domains:
            self._v2fly_status.setText("Не найдено в базе — введите домены вручную")
            return
        existing = [item.strip() for item in self._domains.text().split(",") if item.strip()]
        merged = list(existing)
        seen = {item.lower() for item in existing}
        for domain in domains:
            key = str(domain).strip().lower()
            if key and key not in seen:
                seen.add(key)
                merged.append(str(domain).strip())
        self._domains.setText(", ".join(merged))
        if not self._name.text().strip():
            self._name.setText(service)
        if existing:
            self._v2fly_status.setText(
                f"Загружено {len(domains)} доменов — добавлены к уже введённым"
            )
        else:
            self._v2fly_status.setText(f"Загружено {len(domains)} доменов")

    # ------------------------------------------------------------------
    def _on_accept(self) -> None:
        if not self.name.strip() or (not self.processes and not self.domains):
            self._hint.setText("Заполните название и укажите хотя бы один домен или процесс.")
            return
        self.accept()

    @property
    def name(self) -> str:
        return self._name.text().strip()

    @property
    def processes(self) -> list[str]:
        return [item.strip() for item in self._processes.text().split(",") if item.strip()]

    @property
    def domains(self) -> list[str]:
        return [item.strip().lower() for item in self._domains.text().split(",") if item.strip()]


class SettingsDialog(QDialog):
    """Резервный сервер, DoH, зеркала баз IP, поведение трейя, QUIC и автозапуск.

    Кнопка «Обновить базы IP сейчас» запускает загрузку в отдельном потоке
    (``QThreadPool``), чтобы интерфейс не подвисал; результат показывается
    прямо в диалоге и возвращается наружу через :attr:`update_report`.

    Этап 4А-2:
    * галочка «Блокировать QUIC (UDP 443) для браузерных доменов»;
    * галочка «Запускать вместе с Windows (без запроса UAC)» — управляет
      задачей ``DPN`` Планировщика заданий Windows в фоновом
      потоке, результат выводится в статус-метку диалога;
    * кнопки «Экспорт настроек…» / «Импорт настроек…» — единый JSON-файл
      ``{"version": 1, "settings": ..., "profiles": ...}``.
    """

    #: Эмиссится из фонового потока по завершении обновления баз IP;
    #: замена QMetaObject.invokeMethod, который падает в PySide6 6.12.
    update_finished = Signal(object, str)
    #: Состояние задачи автозапуска, прочитанное в фоновом потоке.
    #: ``None`` — schtasks вернул системную ошибку: галочку не трогаем.
    autostart_state = Signal(object)
    #: Результат включения/выключения автозапуска из фонового потока.
    autostart_result = Signal(bool, str)
    #: Успешный импорт настроек/профилей — главное окно перерисует карточки.
    imported = Signal()

    def __init__(
        self,
        settings: Settings,
        last_update_text: str = "ещё не обновлялись",
        update_now=None,
        parent: QWidget | None = None,
        settings_store: SettingsStore | None = None,
        profile_store: ProfileStore | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Настройки")
        self.setModal(True)
        self.setMinimumWidth(520)
        self._update_now = update_now
        self._updating = False
        self._autostart_busy = False
        self._settings_store = settings_store
        self._profile_store = profile_store
        self.update_report: UpdateReport | None = None
        # Сигнал из фонового потока безопаснее invokeMethod: PySide6 сам
        # маршалит вызов в поток интерфейса (queued connection).
        self.update_finished.connect(self._on_update_done)
        self.autostart_state.connect(self._on_autostart_state)
        self.autostart_result.connect(self._on_autostart_result)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        form = QFormLayout()
        form.setSpacing(10)
        self._fallback = QLineEdit(settings.fallback_url)
        self._fallback.setPlaceholderText("vless://... / ss://... / vmess://... / socks5://host:port")
        self._doh = QLineEdit(settings.doh_url)
        self._doh.setPlaceholderText("https://cloudflare-dns.com/dns-query")
        self._mirror = QLineEdit(settings.github_mirror)
        self._mirror.setPlaceholderText("https://raw.githubusercontent.com (или своё зеркало)")
        self._proxy = QLineEdit(settings.updater_proxy)
        self._proxy.setPlaceholderText("socks5://127.0.0.1:10808 — прокси для загрузки баз")

        for label_text, widget in (
            ("Резервный сервер (Шаг 3)", self._fallback),
            ("DoH-сервер", self._doh),
            ("Зеркало GitHub (базы IP)", self._mirror),
            ("Прокси для загрузки баз", self._proxy),
        ):
            label = QLabel(label_text)
            label.setObjectName("FieldLabel")
            form.addRow(label, widget)
        layout.addLayout(form)

        hint = QLabel(
            "Используется каскадной калибровкой на Шаге 3 и sing-box для "
            "профилей в режиме туннеля."
        )
        hint.setObjectName("FieldLabel")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        layout.addLayout(self._build_lists_block(last_update_text))

        self._tray_check = QCheckBox("Сворачивать в трей при закрытии окна")
        self._tray_check.setChecked(settings.minimize_to_tray)
        layout.addWidget(self._tray_check)

        self._auto_check = QCheckBox("Проверять обновления баз IP при запуске (раз в 24 часа)")
        self._auto_check.setChecked(settings.lists_auto_update)
        layout.addWidget(self._auto_check)

        # --- Этап 4А-2: QUIC и автозапуск ---------------------------------
        self._quic_check = QCheckBox("Блокировать QUIC (UDP 443) для браузерных доменов")
        self._quic_check.setChecked(settings.block_quic)
        self._quic_check.setToolTip(
            "Добавляет zapret-блок --filter-udp=443 с десинхронизацией fake "
            "для браузерных профилей: браузеры не зависают на HTTP/3 и "
            "мгновенно переключаются на TCP TLS."
        )
        layout.addWidget(self._quic_check)

        self._autostart_check = QCheckBox("Запускать вместе с Windows (без запроса UAC)")
        self._autostart_check.setToolTip(
            "Создаёт задачу «DPN» в Планировщике заданий Windows "
            "с запуском при входе в систему от имени администратора."
        )
        self._autostart_check.toggled.connect(self._on_autostart_toggled)
        layout.addWidget(self._autostart_check)

        self._autostart_status = QLabel("")
        self._autostart_status.setObjectName("FieldLabel")
        self._autostart_status.setWordWrap(True)
        layout.addWidget(self._autostart_status)

        # --- Этап 4А-2: экспорт/импорт ------------------------------------
        io_row = QHBoxLayout()
        io_row.setSpacing(8)
        self._export_btn = QPushButton("Экспорт настроек…")
        self._export_btn.setObjectName("Ghost")
        self._export_btn.setCursor(Qt.PointingHandCursor)
        self._export_btn.setEnabled(self._settings_store is not None and self._profile_store is not None)
        self._export_btn.setToolTip(
            "Сохранить настройки и профили в единый JSON-файл"
            if self._export_btn.isEnabled()
            else "Хранилища настроек/профилей недоступны"
        )
        self._export_btn.clicked.connect(self._on_export)
        self._import_btn = QPushButton("Импорт настроек…")
        self._import_btn.setObjectName("Ghost")
        self._import_btn.setCursor(Qt.PointingHandCursor)
        self._import_btn.setEnabled(self._settings_store is not None and self._profile_store is not None)
        self._import_btn.setToolTip(
            "Восстановить настройки и профили из JSON-файла экспорта"
            if self._import_btn.isEnabled()
            else "Хранилища настроек/профилей недоступны"
        )
        self._import_btn.clicked.connect(self._on_import)
        io_row.addWidget(self._export_btn)
        io_row.addWidget(self._import_btn)
        io_row.addStretch(1)
        layout.addLayout(io_row)

        self._io_status = QLabel("")
        self._io_status.setObjectName("FieldLabel")
        self._io_status.setWordWrap(True)
        layout.addWidget(self._io_status)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, self)
        buttons.button(QDialogButtonBox.Ok).setObjectName("Primary")
        buttons.button(QDialogButtonBox.Ok).setText("Сохранить")
        buttons.button(QDialogButtonBox.Cancel).setObjectName("Ghost")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        # Читаем фактическое состояние задачи автозапуска в фоне, чтобы не
        # блокировать открытие диалога на schtasks /query.
        QThreadPool.globalInstance().start(self._query_autostart)

    # ------------------------------------------------------------------
    def _build_lists_block(self, last_update_text: str) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        self._lists_label = QLabel(f"Базы IP/доменов обновлены: {last_update_text}")
        self._lists_label.setObjectName("FieldLabel")
        self._lists_label.setWordWrap(True)
        self._update_btn = QPushButton("Обновить базы IP сейчас")
        self._update_btn.setObjectName("Ghost")
        self._update_btn.setCursor(Qt.PointingHandCursor)
        self._update_btn.setEnabled(callable(self._update_now))
        self._update_btn.clicked.connect(self._on_update_now)
        row.addWidget(self._lists_label, 1)
        row.addWidget(self._update_btn)
        return row

    @Slot()
    def _on_update_now(self) -> None:
        if self._updating or self._update_now is None:
            return
        self._updating = True
        self._update_btn.setEnabled(False)
        self._lists_label.setText("Обновляю базы IP…")

        def task() -> None:
            try:
                report = self._update_now()
            except Exception as exc:  # noqa: BLE001 - не роняем диалог
                report = None
                error = str(exc)
            else:
                error = ""
            # Возврат в поток интерфейса через сигнал (queued connection).
            _safe_emit(self, self.update_finished, report, error)

        QThreadPool.globalInstance().start(task)

    @Slot(object, str)
    def _on_update_done(self, report, error: str) -> None:
        self._updating = False
        self._update_btn.setEnabled(True)
        self.update_report = report
        if error:
            self._lists_label.setText(f"Ошибка обновления баз IP: {error}")
            return
        if report is None:
            self._lists_label.setText("Обновление баз IP не выполнялось")
            return
        text = report.summary()
        if report.warnings:
            text += " — " + report.warnings[0]
        self._lists_label.setText(f"Базы IP/доменов: {text}")

    # ------------------------------------------------------------------
    # Этап 4А-2: автозапуск (Планировщик заданий Windows)
    # ------------------------------------------------------------------
    def _query_autostart(self) -> None:
        """Фоновая задача: читает наличие задачи автозапуска в Планировщике."""
        try:
            enabled = is_autostart_enabled()
        except Exception:  # noqa: BLE001 - schtasks не должен ронять диалог
            log.exception("Ошибка проверки автозапуска")
            enabled = None
        _safe_emit(self, self.autostart_state, enabled)

    @Slot(object)
    def _on_autostart_state(self, enabled) -> None:
        """Чтение состояния завершено: синхронизируем галочку без эмиссии.

        ``None`` означает системную ошибку schtasks — состояние галочки
        не сбрасываем, только поясняем в статус-метке.
        """
        if enabled is None:
            self._autostart_status.setText("Не удалось проверить состояние автозапуска")
            return
        self._autostart_check.blockSignals(True)
        self._autostart_check.setChecked(enabled)
        self._autostart_check.blockSignals(False)
        if not self._autostart_status.text():
            self._autostart_status.setText(
                "Автозапуск включён" if enabled else "Автозапуск выключен"
            )

    @Slot(bool)
    def _on_autostart_toggled(self, checked: bool) -> None:
        """Пользователь переключил автозапуск — schtasks в фоновом потоке."""
        if self._autostart_busy:
            return
        self._autostart_busy = True
        self._autostart_check.setEnabled(False)
        self._autostart_status.setText(
            "Включаю автозапуск…" if checked else "Выключаю автозапуск…"
        )

        def task() -> None:
            try:
                ok, message = enable_autostart() if checked else disable_autostart()
            except Exception as exc:  # noqa: BLE001
                ok, message = False, str(exc)
            _safe_emit(self, self.autostart_result, ok, message)

        QThreadPool.globalInstance().start(task)

    @Slot(bool, str)
    def _on_autostart_result(self, ok: bool, message: str) -> None:
        """Результат включения/выключения автозапуска в статус-метку диалога."""
        self._autostart_busy = False
        self._autostart_check.setEnabled(True)
        self._autostart_check.blockSignals(True)
        self._autostart_check.setChecked(ok)
        self._autostart_check.blockSignals(False)
        self._autostart_status.setText(message)

    # ------------------------------------------------------------------
    # Этап 4А-2: экспорт/импорт настроек и профилей
    # ------------------------------------------------------------------
    @Slot()
    def _on_export(self) -> None:
        if self._settings_store is None or self._profile_store is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Экспорт настроек",
            "dpn-settings.json",
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            profiles = [profile.to_dict() for profile in self._profile_store.all()]
            export_settings_file(Path(path), self._settings_store.value, profiles)
        except (OSError, ValueError) as exc:
            self._io_status.setText(f"Ошибка экспорта: {exc}")
            return
        self._io_status.setText(f"Настройки экспортированы: {path}")

    @Slot()
    def _on_import(self) -> None:
        if self._settings_store is None or self._profile_store is None:
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Импорт настроек",
            "",
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            new_settings, profile_items = import_settings_file(Path(path))
        except (OSError, ValueError) as exc:
            self._io_status.setText(f"Ошибка импорта: {exc}")
            return

        self._settings_store.save(**new_settings.to_dict())
        self._profile_store.replace_all([Profile.from_dict(item) for item in profile_items])
        self._apply_settings_to_form(new_settings)
        self._io_status.setText(
            f"Импортировано: {len(profile_items)} профилей из {path}"
        )
        self.imported.emit()

    def _apply_settings_to_form(self, settings: Settings) -> None:
        """Обновляет поля диалога после импорта."""
        self._fallback.setText(settings.fallback_url)
        self._doh.setText(settings.doh_url)
        self._mirror.setText(settings.github_mirror)
        self._proxy.setText(settings.updater_proxy)
        self._tray_check.setChecked(settings.minimize_to_tray)
        self._auto_check.setChecked(settings.lists_auto_update)
        self._quic_check.setChecked(settings.block_quic)

    # ------------------------------------------------------------------
    @property
    def fallback_url(self) -> str:
        return self._fallback.text().strip()

    @property
    def doh_url(self) -> str:
        return self._doh.text().strip()

    @property
    def github_mirror(self) -> str:
        return self._mirror.text().strip()

    @property
    def updater_proxy(self) -> str:
        return self._proxy.text().strip()

    @property
    def minimize_to_tray(self) -> bool:
        return self._tray_check.isChecked()

    @property
    def lists_auto_update(self) -> bool:
        return self._auto_check.isChecked()

    @property
    def block_quic(self) -> bool:
        return self._quic_check.isChecked()

