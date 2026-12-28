"""QSS-тема **Magnitude Dark**: глубокий графит, индиго-акцент, чистые карточки.

Палитра:
* фон окна — глубокий графит ``#0B0D11``, шапка/панели — ``#0F1218``;
* карточки — ``#13161F`` с тонкой рамкой ``#202634`` и скруглением 12px;
  активная карточка получает акцентную рамку (индиго ``#3B82F6`` /
  изумруд ``#10B981``) и лёгкое свечение верхней границы;
* кнопки — скругление 8px, спокойный тёмный фон ``#1A1F2B`` с рамкой
  ``#2A3244`` и плавным hover ``#242B3B``; главные акцентные кнопки
  («Включить всё», «Калибровка», «Сохранить») — чистый индиго ``#2563EB``
  (hover ``#3B82F6``) с белым жирным текстом, без кислотных градиентов.
"""

from __future__ import annotations

#: Основной фон окна — глубокий графит.
BG = "#0B0D11"
#: Шапка и панели.
SURFACE = "#0F1218"
#: Карточки.
SURFACE_ALT = "#13161F"
#: Поля ввода и вторичные элементы.
FIELD = "#1A1F2B"
#: Рамки.
BORDER = "#202634"
BORDER_SOFT = "#2A3244"
TEXT = "#E6E9EF"
TEXT_DIM = "#8A93A3"
#: Акценты Magnitude Dark.
ACCENT = "#2563EB"
ACCENT_HOVER = "#3B82F6"
ACCENT_DIM = "#1E3A8A"
SUCCESS = "#10B981"
DANGER = "#F87171"
OK = "#10B981"

APP_STYLESHEET = f"""
* {{
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
    color: {TEXT};
    outline: none;
}}

QMainWindow, QDialog {{
    background: {BG};
}}

QWidget {{
    background: transparent;
}}

/* ---------- Верхняя панель ---------- */
QFrame#TopBar {{
    background: {SURFACE};
    border-bottom: 1px solid {BORDER};
}}

QLabel#AppName {{
    font-size: 19px;
    font-weight: 700;
    letter-spacing: 0.5px;
}}

QLabel#AppSubtitle {{
    color: {TEXT_DIM};
    font-size: 12px;
}}

QLabel#EngineDot {{
    font-size: 15px;
    color: {TEXT_DIM};
}}

QLabel#EngineStatus {{
    font-weight: 600;
    color: {TEXT_DIM};
}}

QLabel#EngineStatus[running="true"] {{
    color: {OK};
}}

QFrame#ProxyChip {{
    background: {FIELD};
    border: 1px solid {BORDER_SOFT};
    border-radius: 8px;
}}

QLabel#ProxyChipLabel {{
    color: {TEXT_DIM};
    font-size: 12px;
}}

QLabel#ProxyChipValue {{
    font-family: "Consolas", "Cascadia Mono", monospace;
    color: {ACCENT_HOVER};
    font-size: 13px;
}}

/* ---------- Карточки (Magnitude Dark) ---------- */
QFrame#AppCard {{
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 12px;
}}

/* Активная карточка: полная ледяная бело-голубая рамка вокруг всего
   периметра (свечение по контуру добавляет QGraphicsDropShadowEffect
   в AppCard._apply_active_state). */
QFrame#AppCard[cardEnabled="true"] {{
    border: 1.5px solid #CBE7FF;
    background-color: #151B27;
    border-radius: 12px;
}}

QFrame#AppCard[cardEnabled="true"]:hover {{
    border: 1.5px solid #CBE7FF;
    background-color: #151B27;
    border-radius: 12px;
}}

QLabel#CardTitle {{
    font-size: 15px;
    font-weight: 600;
}}

QLabel#CardMeta {{
    color: {TEXT_DIM};
    font-size: 11px;
}}

QLabel#CardBadge {{
    color: {TEXT_DIM};
    font-size: 11px;
    background: {FIELD};
    border: 1px solid {BORDER_SOFT};
    border-radius: 6px;
    padding: 2px 8px;
}}

QLabel#CardBadge[on="true"] {{
    color: {SUCCESS};
    border: 1px solid {SUCCESS};
}}

/* ---------- Кнопки ---------- */
QPushButton {{
    background: {FIELD};
    border: 1px solid {BORDER_SOFT};
    border-radius: 8px;
    padding: 7px 14px;
}}

QPushButton:hover {{
    background: #242B3B;
    border: 1px solid {BORDER_SOFT};
}}

QPushButton:pressed {{
    background: #171C26;
}}

QPushButton:disabled {{
    color: {TEXT_DIM};
    background: #12151C;
    border: 1px solid {BORDER};
}}

/* Главные акцентные кнопки: «Включить всё», «Калибровка», «Сохранить». */
QPushButton#Primary {{
    background: {ACCENT};
    color: #FFFFFF;
    border: 1px solid {ACCENT};
    font-weight: 700;
}}

QPushButton#Primary:hover {{
    background: {ACCENT_HOVER};
    border: 1px solid {ACCENT_HOVER};
}}

QPushButton#Primary:pressed {{
    background: #1D4ED8;
}}

QPushButton#Primary:disabled {{
    background: #1B2436;
    color: {TEXT_DIM};
    border: 1px solid {BORDER};
}}

QPushButton#Ghost {{
    background: {FIELD};
    border: 1px solid {BORDER_SOFT};
    color: {TEXT_DIM};
}}

QPushButton#Ghost:hover {{
    background: #242B3B;
    color: {TEXT};
    border: 1px solid {BORDER_SOFT};
}}

QPushButton#Danger {{
    background: transparent;
    border: 1px solid #4A2A31;
    color: {DANGER};
}}

QPushButton#Danger:hover {{
    background: #2A1A1E;
    border: 1px solid {DANGER};
}}

/* Вторичное действие на карточке («Настроить»): заметно, но не спорит
   с основной кнопкой «Добавить приложение» и опасным «Удалить». */
QPushButton#SecondaryButton {{
    background: {FIELD};
    border: 1px solid {ACCENT_DIM};
    color: {ACCENT_HOVER};
}}

QPushButton#SecondaryButton:hover {{
    background: #242B3B;
    border: 1px solid {ACCENT_HOVER};
}}

QPushButton#SecondaryButton:pressed {{
    background: #171C26;
}}

QPushButton#SecondaryButton:disabled {{
    color: {TEXT_DIM};
    border: 1px solid {BORDER};
    background: #12151C;
}}

/* ---------- Кнопка питания (PowerPillButton) ---------- */
/* Капсула рисуется целиком в paintEvent (QConicalGradient-обводка);
   QSS только гасит стандартный фон/рамку кнопки, иначе QSS-стили
   перекрывали бы собственную отрисовку виджета. */
QPushButton#PowerPill,
QPushButton#PowerPill:hover,
QPushButton#PowerPill:pressed,
QPushButton#PowerPill:disabled {{
    background: transparent;
    border: none;
    padding: 0px;
}}

/* ---------- Поля ввода ---------- */
QLineEdit, QPlainTextEdit, QTextEdit {{
    background: {FIELD};
    border: 1px solid {BORDER_SOFT};
    border-radius: 8px;
    padding: 7px 10px;
    selection-background-color: {ACCENT};
}}

QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{
    border: 1px solid {ACCENT_HOVER};
}}

QLabel#FieldLabel {{
    color: {TEXT_DIM};
    font-size: 12px;
}}

/* ---------- Выпадающие списки ---------- */
QComboBox {{
    background: {FIELD};
    border: 1px solid {BORDER_SOFT};
    border-radius: 8px;
    padding: 6px 10px;
}}

QComboBox:hover {{
    border: 1px solid {ACCENT_DIM};
}}

QComboBox:focus, QComboBox:on {{
    border: 1px solid {ACCENT_HOVER};
}}

QComboBox:disabled {{
    color: {TEXT_DIM};
    background: #12151C;
}}

QComboBox::drop-down {{
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 22px;
    border: none;
}}

QComboBox::down-arrow {{
    image: none;
    width: 0;
    height: 0;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 5px solid {TEXT_DIM};
    margin-right: 8px;
}}

QComboBox QAbstractItemView {{
    background: {SURFACE};
    border: 1px solid {BORDER_SOFT};
    border-radius: 8px;
    selection-background-color: {ACCENT};
    selection-color: #FFFFFF;
    outline: none;
}}

QComboBox QAbstractItemView::item {{
    padding: 6px 10px;
}}

/* ---------- Скролл ---------- */
QScrollArea {{
    border: none;
    background: transparent;
}}

QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}

QScrollBar::handle:vertical {{
    background: #2A3244;
    border-radius: 5px;
    min-height: 32px;
}}

QScrollBar::handle:vertical:hover {{
    background: {ACCENT_DIM};
}}

QScrollBar::add-line, QScrollBar::sub-line {{
    height: 0;
    width: 0;
}}

/* ---------- Статус-бар ---------- */
QStatusBar {{
    background: {SURFACE};
    border-top: 1px solid {BORDER};
    color: {TEXT_DIM};
}}

QStatusBar::item {{
    border: none;
}}

QStatusBar QLabel {{
    color: {TEXT_DIM};
}}

/* ---------- Тултипы ---------- */
QToolTip {{
    background: {SURFACE_ALT};
    color: {TEXT};
    border: 1px solid {BORDER_SOFT};
    padding: 5px 8px;
}}
"""

#: Обратная совместимость: старый публичный алиас темы.
QSS = APP_STYLESHEET