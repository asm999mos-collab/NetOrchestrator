"""QSS-тема в стиле GearUP Booster: тёмный фон, циановый акцент."""

from __future__ import annotations

BG = "#121417"
SURFACE = "#1E2229"
SURFACE_ALT = "#252A33"
BORDER = "#2E3440"
TEXT = "#E6E9EF"
TEXT_DIM = "#8A93A3"
ACCENT = "#00E5FF"
ACCENT_DIM = "#0B7C8A"
DANGER = "#FF5C6C"
OK = "#3DDC84"

QSS = f"""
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
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 8px;
}}

QLabel#ProxyChipLabel {{
    color: {TEXT_DIM};
    font-size: 12px;
}}

QLabel#ProxyChipValue {{
    font-family: "Consolas", "Cascadia Mono", monospace;
    color: {ACCENT};
    font-size: 13px;
}}

/* ---------- Карточки ---------- */
QFrame#AppCard {{
    background: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: 12px;
}}

QFrame#AppCard[cardEnabled="true"] {{
    border: 1px solid {ACCENT_DIM};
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
    background: {SURFACE_ALT};
    border-radius: 6px;
    padding: 2px 8px;
}}

QLabel#CardBadge[on="true"] {{
    color: {ACCENT};
}}

/* ---------- Кнопки ---------- */
QPushButton {{
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 7px 14px;
}}

QPushButton:hover {{
    border: 1px solid {ACCENT_DIM};
    background: #2B313B;
}}

QPushButton:pressed {{
    background: #20252D;
}}

QPushButton:disabled {{
    color: {TEXT_DIM};
    background: #1A1E24;
}}

QPushButton#Primary {{
    background: {ACCENT};
    color: #06222A;
    border: none;
    font-weight: 600;
}}

QPushButton#Primary:hover {{
    background: #4DEBFF;
}}

QPushButton#Ghost {{
    background: transparent;
    border: 1px solid {BORDER};
    color: {TEXT_DIM};
}}

QPushButton#Ghost:hover {{
    color: {ACCENT};
    border: 1px solid {ACCENT_DIM};
}}

QPushButton#Danger {{
    background: transparent;
    border: 1px solid #4A2A31;
    color: {DANGER};
}}

QPushButton#Danger:hover {{
    background: #2A1A1E;
}}

/* Вторичное действие на карточке («Настроить»): заметно, но не спорит
   с основной кнопкой «Добавить приложение» и опасным «Удалить». */
QPushButton#SecondaryButton {{
    background: {SURFACE_ALT};
    border: 1px solid {ACCENT_DIM};
    color: {ACCENT};
}}

QPushButton#SecondaryButton:hover {{
    background: #2B313B;
    border: 1px solid {ACCENT};
}}

QPushButton#SecondaryButton:pressed {{
    background: #20252D;
}}

QPushButton#SecondaryButton:disabled {{
    color: {TEXT_DIM};
    border: 1px solid {BORDER};
    background: #1A1E24;
}}

/* ---------- Тумблер ---------- */
QCheckBox#Toggle::indicator {{
    width: 44px;
    height: 24px;
    border-radius: 12px;
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
}}

QCheckBox#Toggle::indicator:checked {{
    background: {ACCENT_DIM};
    border: 1px solid {ACCENT};
}}

/* ---------- Поля ввода ---------- */
QLineEdit, QPlainTextEdit, QTextEdit {{
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 7px 10px;
    selection-background-color: {ACCENT_DIM};
}}

QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{
    border: 1px solid {ACCENT};
}}

QLabel#FieldLabel {{
    color: {TEXT_DIM};
    font-size: 12px;
}}

/* ---------- Выпадающие списки ---------- */
QComboBox {{
    background: {SURFACE_ALT};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 6px 10px;
}}

QComboBox:hover {{
    border: 1px solid {ACCENT_DIM};
}}

QComboBox:focus, QComboBox:on {{
    border: 1px solid {ACCENT};
}}

QComboBox:disabled {{
    color: {TEXT_DIM};
    background: #1A1E24;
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
    border: 1px solid {BORDER};
    border-radius: 8px;
    selection-background-color: {ACCENT_DIM};
    selection-color: {TEXT};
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
    background: #333A45;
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
    border: 1px solid {BORDER};
    padding: 5px 8px;
}}
"""
