"""Быстрая сетевая проверка доступности (Lazy Check).

Используется при включении тумблера на карточке: если сохранённая стратегия
профиля уже работает — калибровка не нужна.

Этап 4А-2: перед прямым HTTP-запросом (``proxy_url is None``) хост
резолвится через ``socket.getaddrinfo`` и IP проверяется модулем
``ipaddress``. Если DNS возвращает заглушку провайдера (loopback,
unspecified, private или link-local адреса) — цель считается
недоступной, чтобы калибратор перевёл профиль на DoH / sing-box.

Этап 4Б-2: вместо пустого HEAD выполняется GET со ``stream=True`` и
замеряется **реальная передача данных** в пределах общего дедлайна
``timeout``: читается минимум ``min_bytes`` (по умолчанию 16 КБ). Это
позволяет отличить искусственный шейпинг провайдера (соединение висит и
отдаёт меньше ``min_bytes`` без EOF) от честного маленького ответа
(сервер отдал весь файл целиком до накопления ``min_bytes``).
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import ssl
import time
from urllib.parse import urlparse

import httpx

log = logging.getLogger("netorchestrator.checker")

#: Коды, при которых считаем, что соединение прошло (даже если контент не тот).
ACCEPTABLE_STATUS = 500

#: Минимальный объём реально переданных данных для успеха (16 КБ).
#: 64 КБ отбрасывали медленно стартующие страницы (например, RuTracker)
#: как ложно «замедленные»: за 2.5 с они успевают отдать меньше 64 КБ.
MIN_BYTES = 16384

#: Дефолтный общий дедлайн проверки (секунды).
DEFAULT_TIMEOUT = 2.5

#: Размер чанка при чтении потока.
CHUNK_SIZE = 16384


def _is_stub_ip(raw: str) -> bool:
    """IP принадлежит «заглушечным» диапазонам провайдера/DNS-подмены.

    Loopback (127.0.0.0/8, ::1), unspecified (0.0.0.0, ::), private
    (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) и link-local (169.254.0.0/16).
    """
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified or ip.is_private or ip.is_link_local


def check_dns_not_stubbed(host: str) -> bool:
    """``True`` — хост резолвится в публичный адрес; ``False`` — заглушка или ошибка DNS.

    Ошибки ``socket.gaierror`` трактуются как «недоступно» (``False``):
    DNS-подмена или отсутствие резолва — повод для калибровки.

    Заглушкой считается ответ **только если ВСЕ** резолвленные адреса
    приватные/локальные. При смешанном ответе (есть хотя бы один публичный
    IP — например, CDN отдаёт и публичный, и служебный адрес) DNS считается
    валидным: иначе ложные срабатывания отбрасывали бы рабочие сайты.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        log.debug("check_dns_not_stubbed(%s): ошибка резолва %s", host, exc)
        return False
    if not infos:
        return False
    ips = [str(info[4][0]) for info in infos]
    if all(_is_stub_ip(ip) for ip in ips):
        log.debug("check_dns_not_stubbed(%s): DNS-заглушка %s", host, ", ".join(ips))
        return False
    return True


def quick_check(
    url: str,
    proxy_url: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    min_bytes: int = MIN_BYTES,
) -> bool:
    """Один быстрый запрос: ``True`` — цель доступна.

    Этап 4Б-2: вместо пустого HEAD выполняется ``GET`` со ``stream=True``
    и замеряется реальная передача данных в пределах общего дедлайна
    ``timeout`` (``time.monotonic()``): чанки читаются, пока не накопится
    ``min_bytes`` (16 КБ по умолчанию — медленно стартующие страницы не
    отбрасываются ложно как «замедленные»).

    Условия успеха:

    * HTTP-статус < 500;
    * и либо скачано ``>= min_bytes`` в пределах ``timeout``, либо сервер
      честно отдал весь файл целиком (EOF до накопления ``min_bytes`` —
      маленькая главная страница или API-ответ) без обрыва и зависания.

    Если соединение висит и за отведённое время отдало меньше ``min_bytes``
    без EOF (искусственный шейпинг провайдера) — ``False``.

    При прямой проверке (``proxy_url is None``) сначала исключается DNS-
    подмена: резолв в loopback/private/link-local означает заглушку
    провайдера, и цель сразу считается недоступной.
    """
    if not url:
        return False

    if proxy_url is None:
        host = urlparse(url).hostname
        if host and not check_dns_not_stubbed(host):
            return False

    client_kwargs: dict = {"timeout": timeout, "follow_redirects": True}
    if proxy_url:
        # httpx >= 0.28: аргумент ``proxies=`` удалён, используется ``proxy=``.
        # Сравнение версий — по кортежу чисел, а не по строке ("0.9" > "0.10" строкой).
        version = tuple(int(x) for x in httpx.__version__.split(".")[:2])
        if version >= (0, 28):
            client_kwargs["proxy"] = proxy_url
        else:
            client_kwargs["proxies"] = {"all://": proxy_url}

    try:
        with httpx.Client(**client_kwargs) as client:
            deadline = time.monotonic() + timeout
            received = 0
            with client.stream("GET", url) as response:
                if response.status_code >= ACCEPTABLE_STATUS:
                    log.debug("quick_check(%s): статус %d", url, response.status_code)
                    return False
                for chunk in response.iter_bytes(chunk_size=CHUNK_SIZE):
                    received += len(chunk)
                    if received >= min_bytes:
                        return True
                    if time.monotonic() >= deadline:
                        # Шейпинг: за отведённое время отдано меньше min_bytes
                        # и EOF не наступило — соединение искусственно замедлено.
                        log.debug(
                            "quick_check(%s): шейпинг — %d из %d байт за %.2f c",
                            url, received, min_bytes, timeout,
                        )
                        return False
                # EOF до накопления min_bytes: сервер честно отдал весь
                # ответ целиком (маленькая страница / API-ответ) — успех.
                return True
    except httpx.TimeoutException:
        log.debug("quick_check(%s): таймаут %.2f c", url, timeout)
        return False
    except (ssl.SSLError, httpx.HTTPError, OSError, ValueError, ImportError) as exc:
        # ImportError — нет SOCKS-транспорта (socksio не установлен):
        # проверка не должна ронять прогон, возвращаем False.
        log.debug("quick_check(%s): ошибка %s", url, exc)
        return False


def check_via_proxy(url: str, proxy_host: str, proxy_port: int, timeout: float = 2.0) -> bool:
    """Проверка цели через локальный прокси (используется Шагом 3 калибровки)."""
    return quick_check(url, proxy_url=f"socks5h://{proxy_host}:{proxy_port}", timeout=timeout)
