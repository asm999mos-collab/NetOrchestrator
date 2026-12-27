"""NetOrchestrator — точка входа.

Проверяет права администратора, затем единственный экземпляр приложения,
инициализирует очистку среды и запускает GUI. При любом завершении добивает
процессы движков и восстанавливает системный прокси.
"""

from __future__ import annotations

import ctypes
import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

# Frozen-совместимый путь: в PyInstaller-сборке __file__ указывает на _MEIPASS,
# а ресурсы (bin/, configs/) лежат рядом с exe.
BASE_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
BIN_DIR = BASE_DIR / "bin"
CONFIGS_DIR = BASE_DIR / "configs"
HOSTLISTS_DIR = CONFIGS_DIR / "hostlists"
LISTS_DIR = CONFIGS_DIR / "lists"
PROFILES_FILE = CONFIGS_DIR / "profiles.json"
SETTINGS_FILE = CONFIGS_DIR / "settings.json"
PROXY_BACKUP_FILE = CONFIGS_DIR / "proxy_backup.json"

SINGLE_INSTANCE_KEY = "NetOrchestrator_SingleInstance"


def setup_logging() -> None:
    """Настраивает логирование.

    В ``--windowed``-сборке PyInstaller ``sys.stdout``/``sys.stderr`` равны
    ``None``, и ``StreamHandler`` уронил бы процесс на первом же ``log.info``.
    В этом случае пишем в ``configs/netorchestrator.log`` с ротацией.
    """
    handlers: list[logging.Handler] = []
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler(sys.stderr))
    if not handlers:
        log_file = BASE_DIR / "configs" / "netorchestrator.log"
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(
            RotatingFileHandler(
                log_file, maxBytes=2_000_000, backupCount=2, encoding="utf-8"
            )
        )
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
    )


setup_logging()
log = logging.getLogger("netorchestrator")


def is_admin() -> bool:
    """Права администратора нужны для WinDivert (winws.exe)."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def ensure_directories() -> None:
    for path in (BIN_DIR, HOSTLISTS_DIR, LISTS_DIR):
        path.mkdir(parents=True, exist_ok=True)
        gitkeep = path / ".gitkeep"
        if not gitkeep.exists():
            gitkeep.touch()


def acquire_single_instance(qapplication) -> bool:
    """Блокировка второго экземпляра через QSharedMemory.

    Вызывается **после** проверки прав администратора и **до** Cleaner.start():
    перезапуск от администратора создаёт новый процесс, и если бы захват
    происходил раньше, неэлевированная копия удержала бы ключ, а её
    элевированный «брат» увидел бы её как чужой экземпляр и отказался
    стартовать. Заодно вторая копия не убьёт движки уже работающего окна.
    """
    from PySide6.QtCore import QSharedMemory
    from PySide6.QtWidgets import QMessageBox

    guard = QSharedMemory(SINGLE_INSTANCE_KEY)
    if guard.attach():
        QMessageBox.warning(
            None,
            "NetOrchestrator уже запущен",
            "NetOrchestrator уже работает в другом окне.\n"
            "Повторный запуск не выполняется: это могло бы остановить "
            "движки обхода DPI.",
        )
        return False
    if not guard.create(1):
        # Другая копия успела создаться между attach() и create().
        QMessageBox.warning(
            None,
            "NetOrchestrator уже запущен",
            "Не удалось захватить единственный экземпляр приложения.",
        )
        return False
    # Держим ссылку живой до выхода процесса.
    qapplication.setProperty("singleInstanceGuard", guard)
    return True


def relaunch_as_admin() -> bool:
    """Запрашивает UAC и перезапускает процесс. True — текущий процесс уходит."""
    from PySide6.QtWidgets import QMessageBox

    if is_admin():
        return False

    answer = QMessageBox.question(
        None,
        "Требуются права администратора",
        "Для управления трафиком (WinDivert) нужны права администратора.\n\n"
        "Перезапустить NetOrchestrator от администратора?",
        QMessageBox.Yes | QMessageBox.No,
        QMessageBox.Yes,
    )
    if answer != QMessageBox.Yes:
        log.warning("Приложение запущено без прав администратора")
        return False

    params = " ".join(f'"{arg}"' for arg in sys.argv)
    try:
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    except OSError as exc:
        log.error("Не удалось перезапуститься от администратора: %s", exc)
        return True
    return True


def main() -> int:
    ensure_directories()

    from PySide6.QtWidgets import QApplication

    from core.calibrator import Calibrator
    from core.cleaner import Cleaner
    from core.process_manager import ProcessManager
    from core.profiles import ProfileStore
    from core.settings import SettingsStore
    from core.updater import Updater
    from ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("NetOrchestrator")
    app.setOrganizationName("NetOrchestrator")
    # Закрытие окна не должно убивать процесс: он живёт в системном трее.
    app.setQuitOnLastWindowClosed(False)

    # Порядок важен: сначала UAC-перезапуск, и только потом захват
    # единственного экземпляра — иначе неэлевированная копия заблокировала
    # бы собственную элевированную.
    if relaunch_as_admin():
        return 0

    if not acquire_single_instance(app):
        return 0

    # Очистка включается только после захвата единственного экземпляра.
    cleaner = Cleaner(backup_path=PROXY_BACKUP_FILE, own_bin_dir=BIN_DIR)
    cleaner.start()

    store = ProfileStore(PROFILES_FILE)
    store.load()
    settings_store = SettingsStore(SETTINGS_FILE)
    settings_store.load()
    manager = ProcessManager(BIN_DIR, HOSTLISTS_DIR, CONFIGS_DIR, settings_store)
    manager.bind_profile_store(store)

    updater = Updater(LISTS_DIR, settings_store)
    manager.bind_updater(updater)

    calibrator = Calibrator(store, manager, configs_dir=CONFIGS_DIR)

    window = MainWindow(
        store,
        manager,
        settings_store,
        calibrator,
        updater=updater,
        cleaner_warnings=cleaner.warnings,
    )
    # Предупреждения апдейтера идут в статус-бар, а не в лог.
    updater.set_message_callback(window.notify)

    window.show()
    window.start_background_services()

    exit_code = 0
    try:
        exit_code = app.exec()
    finally:
        # Гарантированная очистка: процессы движков и системный прокси.
        manager.stop()
        cleaner.stop()
        log.info("Очистка среды завершена")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())