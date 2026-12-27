"""Фоновый Watchdog живучести активных профилей.

Раз в ``interval`` секунд (по умолчанию 150 = 2.5 минуты) обходит **только
включённые** профили (``enabled=True``) и делает лёгкую проверку
``quick_check(profile.check_url, timeout=2.0)``:

* профиль на движке ``byedpi`` — через его локальный SOCKS5-порт;
* профиль на движке ``singbox`` — через локальный mixed-порт (10808);
* профиль на ``zapret`` — напрямую (обход работает на уровне пакетов).

Два провала подряд (и если профиль сейчас не калибруется) — запрос на
каскадную перекалибровку и уведомление в статус-бар / системный трей.

Выключенные карточки (``enabled=False``) не проверяются вообще.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Callable

from .checker import quick_check
from .profiles import ENGINE_BYEDPI, ENGINE_SINGBOX, Profile, ProfileStore
from .settings import SettingsStore

log = logging.getLogger("netorchestrator.watchdog")

#: Период обхода активных профилей, секунд (2.5 минуты).
DEFAULT_INTERVAL = 150.0

#: Сколько провалов подряд считаются деградацией.
DEFAULT_THRESHOLD = 2

#: Таймаут одной проверки, секунд.
DEFAULT_TIMEOUT = 2.0


@dataclass
class WatchdogReport:
    """Результат одного прохода обхода."""

    checked: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    recalibrate: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


class Watchdog:
    """Периодически проверяет живучсть включённых профилей."""

    def __init__(
        self,
        store: ProfileStore,
        settings_store: SettingsStore,
        *,
        interval: float = DEFAULT_INTERVAL,
        threshold: int = DEFAULT_THRESHOLD,
        timeout: float = DEFAULT_TIMEOUT,
        on_recalibrate: Callable[[str], None] | None = None,
        on_message: Callable[[str], None] | None = None,
        is_busy: Callable[[str], bool] | None = None,
    ) -> None:
        self._store = store
        self._settings = settings_store
        self._interval = float(interval)
        self._threshold = max(1, int(threshold))
        self._timeout = float(timeout)
        self._on_recalibrate = on_recalibrate or (lambda profile_id: None)
        self._on_message = on_message or (lambda text: None)
        self._is_busy = is_busy or (lambda profile_id: False)

        self._failures: dict[str, int] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Жизненный цикл
    # ------------------------------------------------------------------
    @property
    def interval(self) -> float:
        return self._interval

    def start(self) -> None:
        """Запускает фоновый поток. Повторный вызов игнорируется."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run, name="netorchestrator-watchdog", daemon=True
            )
            self._thread.start()
        log.info("Watchdog запущен: интервал %.0f c, порог %d провала", self._interval, self._threshold)

    def stop(self) -> None:
        """Останавливает фоновый поток и сбрасывает счётчики."""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(1.0, self._timeout * 2))
        with self._lock:
            self._thread = None
            self._failures.clear()
        log.info("Watchdog остановлен")

    def _run(self) -> None:
        while not self._stop.is_set():
            # wait() вместо sleep(): stop() прерывает ожидание мгновенно.
            if self._stop.wait(self._interval):
                break
            try:
                self.check_once()
            except Exception as exc:  # noqa: BLE001 - поток не должен умирать
                log.exception("Watchdog: непредвиденная ошибка — %s", exc)

    # ------------------------------------------------------------------
    # Проверка
    # ------------------------------------------------------------------
    def check_once(self) -> WatchdogReport:
        """Один проход по включённым профилям. Возвращает отчёт (удобно тестить)."""
        report = WatchdogReport()
        settings = self._settings.value

        for profile in self._store.all():
            if self._stop.is_set():
                break
            if not profile.enabled:
                # Выключенные карточки не проверяем и не считаем.
                self._reset(profile.id)
                continue

            report.checked.append(profile.id)

            if self._is_busy(profile.id):
                # Идёт калибровка — не мешаем ей и не копим провалы.
                report.skipped.append(profile.id)
                self._reset(profile.id)
                continue

            if self._probe(profile, settings):
                self._reset(profile.id)
                continue

            report.failed.append(profile.id)
            failures = self._bump(profile.id)
            log.debug("Watchdog: %r — провал %d/%d", profile.name, failures, self._threshold)
            if failures < self._threshold:
                continue

            self._reset(profile.id)
            report.recalibrate.append(profile.id)
            message = (
                f"«{profile.name}» перестал работать ({failures} проверки подряд) — "
                "запускаю перекалибровку"
            )
            log.warning(message)
            self._on_message(message)
            self._on_recalibrate(profile.id)

        return report

    def _probe(self, profile: Profile, settings) -> bool:
        """Лёгкая проверка доступности цели профиля."""
        url = profile.check_url
        if not url:
            return False
        proxy = self.proxy_url_for(profile, settings)
        return quick_check(url, proxy_url=proxy, timeout=self._timeout)

    @staticmethod
    def proxy_url_for(profile: Profile, settings) -> str | None:
        """Локальный прокси, через который проверяется профиль (или None)."""
        if profile.active_engine == ENGINE_BYEDPI and profile.local_port:
            return f"socks5h://127.0.0.1:{profile.local_port}"
        if profile.active_engine == ENGINE_SINGBOX:
            return f"socks5h://127.0.0.1:{settings.mixed_port}"
        return None

    # ------------------------------------------------------------------
    # Счётчики провалов
    # ------------------------------------------------------------------
    def _bump(self, profile_id: str) -> int:
        with self._lock:
            self._failures[profile_id] = self._failures.get(profile_id, 0) + 1
            return self._failures[profile_id]

    def _reset(self, profile_id: str) -> None:
        with self._lock:
            self._failures.pop(profile_id, None)

    def failure_count(self, profile_id: str) -> int:
        with self._lock:
            return self._failures.get(profile_id, 0)