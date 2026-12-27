"""Очистка среды NetOrchestrator.

Отвечает за:

1. Убийство зависших дочерних процессов движков (winws.exe, ciadpi.exe,
   sing-box.exe) при старте и при выходе приложения. Сторонний zapret,
   запущенный вне папки ``bin/``, не убивается молча — по нему
   формируется предупреждение для UI.
2. Системный прокси Windows (``HKCU\\...\\Internet Settings``): исходные
   значения сохраняются в ``configs/proxy_backup.json`` и восстанавливаются
   при сбросе; после аварийного завершения прошлой сессии прокси на
   ``127.0.0.1:10808`` сбрасывается при старте.
"""

from __future__ import annotations

import ctypes
import json
import logging
import threading
import time
from pathlib import Path
from typing import Iterable

import psutil

try:  # pragma: no cover - модуль доступен только под Windows
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

log = logging.getLogger("netorchestrator.cleaner")

#: Процессы, которые добиваются при старте/выходе.
TARGET_PROCESSES: tuple[str, ...] = ("winws.exe", "ciadpi.exe", "sing-box.exe")

INTERNET_SETTINGS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
OUR_PROXY_MARKER = "127.0.0.1:10808"

_WM_SETTINGCHANGE = 0x001A
_HWND_BROADCAST = 0xFFFF
_SMTO_ABORTIFHUNG = 0x0002

_GRACEFUL_TIMEOUT = 3.0
_POLL_INTERVAL = 0.1


class Cleaner:
    """Управление «грязным» состоянием системы: процессы + прокси."""

    def __init__(
        self,
        targets: Iterable[str] = TARGET_PROCESSES,
        proxy_server: str = OUR_PROXY_MARKER,
        backup_path: Path | None = None,
        own_bin_dir: Path | None = None,
    ) -> None:
        self._targets = {name.lower() for name in targets}
        self._proxy_server = proxy_server
        self._backup_path = Path(backup_path) if backup_path else None
        self._own_bin_dir = Path(own_bin_dir).resolve() if own_bin_dir else None
        self._lock = threading.RLock()
        self._proxy_enabled_by_us = False
        self._started = False
        #: Предупреждения для статус-бара (сторонний zapret и т.п.).
        self.warnings: list[str] = []

    # ------------------------------------------------------------------
    # Жизненный цикл
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Вызывается один раз при запуске приложения."""
        with self._lock:
            if self._started:
                return
            self._started = True
        self.recover_proxy_after_crash()
        killed = self.kill_stale_processes()
        if killed:
            log.info("При старте добиты зависшие процессы: %s", ", ".join(killed))

    def stop(self) -> None:
        """Вызывается при выходе приложения. Безопасен для повторного вызова."""
        with self._lock:
            if not self._started:
                return
            self._started = False
        killed = self.kill_stale_processes()
        if killed:
            log.info("При выходе добиты процессы: %s", ", ".join(killed))
        self.reset_proxy()

    # ------------------------------------------------------------------
    # Процессы
    # ------------------------------------------------------------------
    def kill_stale_processes(self) -> list[str]:
        """Завершает процессы из ``TARGET_PROCESSES``, кроме стороннего zapret."""
        killed: list[str] = []
        for proc in self._iter_targets():
            name = (proc.info.get("name") or "?").lower()
            if self._is_foreign(proc):
                message = (
                    f"Обнаружен сторонний {name} (pid={proc.pid}) вне папки bin/ — "
                    "он не тронут. Остановите его вручную, если мешает обходу DPI."
                )
                log.warning(message)
                self.warnings.append(message)
                continue
            try:
                proc.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as exc:
                log.debug("Не удалось завершить %s (pid=%s): %s", name, proc.pid, exc)
                continue
            if self._wait_gone(proc):
                try:
                    proc.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass
                self._wait_gone(proc, timeout=1.0)
            killed.append(name)
        return killed

    def _is_foreign(self, proc: psutil.Process) -> bool:
        """Процесс запущен из другой папки (сторонняя служба zapret)."""
        if self._own_bin_dir is None:
            return False
        try:
            exe = Path(proc.exe()).resolve()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, AttributeError):
            # Пути не видно — считаем «нашим», чтобы добить зависший процесс.
            return False
        return self._own_bin_dir not in exe.parents

    def _iter_targets(self) -> list[psutil.Process]:
        found: list[psutil.Process] = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                name = (proc.info.get("name") or "").lower()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
            if name in self._targets:
                found.append(proc)
        return found

    @staticmethod
    def _wait_gone(proc: psutil.Process, timeout: float = _GRACEFUL_TIMEOUT) -> bool:
        """Ждёт исчезновения процесса. ``True`` — процесс всё ещё жив."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                proc.wait(timeout=_POLL_INTERVAL)
                return False
            except psutil.TimeoutExpired:
                continue
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                return False
        return True

    # ------------------------------------------------------------------
    # Прокси Windows
    # ------------------------------------------------------------------
    def enable_proxy(self, server: str | None = None) -> bool:
        """Включает системный прокси, сохраняя исходные значения в бэкап."""
        if winreg is None:
            log.warning("winreg недоступен: прокси не изменён")
            return False
        server = server or self._proxy_server
        original = self.read_proxy()
        self._write_backup(original)
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.*")
        except OSError as exc:
            log.error("Не удалось включить прокси: %s", exc)
            return False
        with self._lock:
            self._proxy_enabled_by_us = True
        self._broadcast_settings_change()
        log.info("Системный прокси включён: %s", server)
        return True

    def reset_proxy(self) -> bool:
        """Восстанавливает прокси из бэкапа (или выключает, если бэкапа нет)."""
        if winreg is None:
            return False
        with self._lock:
            enabled_by_us = self._proxy_enabled_by_us
            self._proxy_enabled_by_us = False

        backup = self._read_backup()
        if backup is None:
            if not enabled_by_us:
                return False
            backup = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": ""}

        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(backup.get("ProxyEnable", 0)))
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(backup.get("ProxyServer", "")))
                winreg.SetValueEx(
                    key, "ProxyOverride", 0, winreg.REG_SZ, str(backup.get("ProxyOverride", ""))
                )
        except OSError as exc:
            log.error("Не удалось восстановить прокси: %s", exc)
            return False

        self._clear_backup()
        self._broadcast_settings_change()
        log.info("Настройки прокси восстановлены из бэкапа")
        return True

    def recover_proxy_after_crash(self) -> bool:
        """Сбрасывает прокси, оставшийся от аварийно завершившейся сессии."""
        if winreg is None:
            return False
        current = self.read_proxy()
        server = str(current.get("ProxyServer", ""))
        if not current.get("ProxyEnable") or OUR_PROXY_MARKER not in server:
            return False
        log.warning("Обнаружен прокси %s от прошлой сессии — сбрасываю", server)
        if self._read_backup() is not None:
            # Есть бэкап прошлой сессии — восстанавливаем исходные настройки.
            return self.reset_proxy()
        return self._force_disable_proxy()

    def _force_disable_proxy(self) -> bool:
        """Прокси включён нами (или бэкапа нет) — просто выключаем."""
        if winreg is None:
            return False
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        except OSError as exc:
            log.error("Не удалось выключить прокси: %s", exc)
            return False
        self._clear_backup()
        self._broadcast_settings_change()
        log.info("Прокси от прошлой сессии выключен (ProxyEnable=0)")
        return True

    @staticmethod
    def read_proxy() -> dict:
        """Читает текущие значения прокси из реестра."""
        if winreg is None:
            return {}
        result: dict = {}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_PATH, 0, winreg.KEY_READ) as key:
                for name in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
                    try:
                        value, _ = winreg.QueryValueEx(key, name)
                        result[name] = value
                    except OSError:
                        result[name] = 0 if name == "ProxyEnable" else ""
        except OSError as exc:
            log.debug("Не удалось прочитать настройки прокси: %s", exc)
        return result

    # ------------------------------------------------------------------
    # Бэкап прокси
    # ------------------------------------------------------------------
    def _write_backup(self, data: dict) -> None:
        if self._backup_path is None:
            return
        try:
            self._backup_path.parent.mkdir(parents=True, exist_ok=True)
            self._backup_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        except (OSError, TypeError, ValueError) as exc:
            log.error("Не удалось сохранить бэкап прокси: %s", exc)

    def _read_backup(self) -> dict | None:
        if self._backup_path is None or not self._backup_path.exists():
            return None
        try:
            data = json.loads(self._backup_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (json.JSONDecodeError, OSError) as exc:
            log.error("Бэкап прокси повреждён: %s", exc)
            return None

    def _clear_backup(self) -> None:
        if self._backup_path is None:
            return
        try:
            self._backup_path.unlink(missing_ok=True)
        except OSError as exc:
            log.debug("Не удалось удалить бэкап прокси: %s", exc)

    @staticmethod
    def _broadcast_settings_change() -> None:
        """Сообщает Windows об изменении настроек IE, чтобы прокси применился."""
        if winreg is None:
            return
        try:
            ctypes.windll.user32.SendMessageTimeoutW(
                _HWND_BROADCAST, _WM_SETTINGCHANGE, 0, "Internet Settings", _SMTO_ABORTIFHUNG, 5000, None
            )
        except Exception as exc:  # pragma: no cover - косметика
            log.debug("WM_SETTINGCHANGE не отправлен: %s", exc)
