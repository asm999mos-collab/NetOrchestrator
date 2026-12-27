"""Скачивание и распаковка бинарников движков в ``bin/``.

Источники (проверены на доступность):

* **zapret** — ``bol-van/zapret``, архив содержит ``binaries/windows-x86_64/``
  с ``winws.exe``, ``WinDivert.dll``, ``WinDivert64.sys``, ``cygwin1.dll``,
  ``mdig.exe``, ``ip2net.exe`` и ``files/fake/quic_initial_www_google_com.bin``;
* **WinDivert** — ``basil00/WinDivert``, ``x64/`` с ``WinDivert.dll`` и
  ``WinDivert64.sys`` (нужны, если в сборке zapret их не оказалось);
* **sing-box** — ``SagerNet/sing-box``, ``sing-box.exe``;
* **ByeDPI** — ``hufrea/byedpi``, ``ciadpi.exe``.

Ссылки на релизы GitHub живут вечно только пока тег не переедет: зашитый
``releases/download/...`` URL иногда отдаёт HTML-страницу 404 вместо архива.
Поэтому URL разрешается динамически через GitHub API
``/repos/<owner>/<repo>/releases/latest`` — **до** скачивания для zapret,
sing-box и ByeDPI (скрипт сам подтягивает свежие версии всех трёх движков),
и как fallback для остальных архивов, если прямой URL отдал не zip.

Запуск::

    .venv\\Scripts\\python.exe scripts\\fetch_binaries.py
    .venv\\Scripts\\python.exe scripts\\fetch_binaries.py --force --only sing-box
    .venv\\Scripts\\python.exe scripts\\fetch_binaries.py --proxy http://127.0.0.1:7890

Скрипт ничего не запускает: он только качает и распаковывает.
"""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

import httpx

BASE_DIR = Path(__file__).resolve().parent.parent
BIN_DIR = BASE_DIR / "bin"

DOWNLOAD_TIMEOUT = httpx.Timeout(60.0, connect=15.0)
CHUNK_SIZE = 1 << 16  # 64 KiB

#: GitHub API требует User-Agent, иначе отвечает 403.
GITHUB_API = "https://api.github.com/repos/{repo}/releases/latest"
USER_AGENT = "NetOrchestrator/fetch_binaries"

#: Ассеты, которые никогда не подходят под Windows-сборку.
ZIP_EXCLUDE: tuple[str, ...] = ("-openwrt", "-linux", "-macos", "-android", "-ios", "-darwin")

log = logging.getLogger("netorchestrator.fetch")


@dataclass(frozen=True)
class Archive:
    """Один архив с бинарниками и какие файлы из него нужны."""

    key: str
    url: str
    #: Имя файла в архиве (или подкаталог) -> имя в bin/.
    members: dict[str, str] = field(default_factory=dict)
    #: Каталог внутри архива, из которого берём всё, что подходит по маске.
    folder: str = ""
    patterns: tuple[str, ...] = ()
    #: Файлы, ищемые по basename в любом месте архива (вне folder/patterns).
    extra_members: dict[str, str] = field(default_factory=dict)
    description: str = ""
    #: ``owner/repo`` для GitHub API — источник актуальной ссылки на релиз.
    repo: str = ""
    #: Разрешать ссылку через API **до** скачивания (иначе — только fallback).
    api_first: bool = False
    #: Приоритетный отбор ассета: кортеж *альтернатив*, каждая — кортеж
    #: подстрок, которые должны встречаться в имени все сразу (AND внутри
    #: альтернативы, OR между альтернативами).
    #: Если альтернативы заданы, но ни один ассет не подошёл — ссылка не
    #: угадывается (None), и остаётся зашитый ``url`` как fallback.
    prefer: tuple[tuple[str, ...], ...] = ()


#: Имя QUIC fake-файла для zapret ``--dpi-desync-fake-quic`` (из архива bol-van/zapret).
QUIC_FAKE_NAME = "quic_initial_www_google_com.bin"
TLS_FAKE_NAME = "tls_clienthello_www_google_com.bin"

ARCHIVES: tuple[Archive, ...] = (
    Archive(
        key="zapret",
        url="https://github.com/bol-van/zapret/releases/download/v72.13/zapret-v72.13.zip",
        folder="binaries/windows-x86_64",
        patterns=("winws.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll", "mdig.exe", "ip2net.exe"),
        extra_members={QUIC_FAKE_NAME: QUIC_FAKE_NAME, TLS_FAKE_NAME: TLS_FAKE_NAME},
        description="zapret (winws.exe) + WinDivert",
        repo="bol-van/zapret",
        api_first=True,
    ),
    Archive(
        key="windivert",
        url="https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
        folder="x64",
        patterns=("WinDivert.dll", "WinDivert64.sys"),
        description="WinDivert 2.2.2 (драйвер + DLL)",
        repo="basil00/WinDivert",
    ),
    Archive(
        key="sing-box",
        url="https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-amd64.zip",
        members={"sing-box.exe": "sing-box.exe"},
        description="sing-box 1.14.11",
        repo="SagerNet/sing-box",
        api_first=True,
        # Иначе первым .zip уйдёт SFM-*.dSYMs.zip (отладочные символы macOS),
        # а токен с расширением отсекает ...-windows-amd64-legacy-windows-7.zip.
        prefer=(("windows-amd64.zip",),),
    ),
    Archive(
        key="byedpi",
        url="https://github.com/hufrea/byedpi/releases/download/v0.17.3/byedpi-17.3-x86_64-w64.zip",
        members={"ciadpi.exe": "ciadpi.exe"},
        description="ByeDPI 17.3 (ciadpi.exe)",
        repo="hufrea/byedpi",
        api_first=True,
        # Первый .zip в релизе — byedpi-*-i686-w64.zip (32 бита): нужен именно x86_64.
        prefer=(("x86_64", "w64"), ("x86_64", "win")),
    ),
)

#: Ключи, которые обязаны появиться в bin/ для полноценной работы.
REQUIRED_KEYS = ("zapret", "sing-box", "byedpi")

#: Файлы, без которых сборка бессмысленна (проверяются в конце main()).
EXPECTED_BINARIES = (
    "winws.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "ciadpi.exe",
    "sing-box.exe",
    QUIC_FAKE_NAME,
)


# ----------------------------------------------------------------------
# Загрузка
# ----------------------------------------------------------------------
def make_client(proxy: str | None = None) -> httpx.Client:
    """Клиент с таймаутом и редиректами; ``proxy`` — http/socks5 прокси."""
    kwargs: dict = {"timeout": DOWNLOAD_TIMEOUT, "follow_redirects": True}
    if proxy:
        kwargs["proxy"] = proxy
    return httpx.Client(**kwargs)


def download(url: str, destination: Path, client: httpx.Client) -> Path:
    """Скачивает архив потоково, показывая прогресс в процентах."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(destination.suffix + ".part")

    with client.stream("GET", url) as response:
        response.raise_for_status()
        total = int(response.headers.get("Content-Length") or 0)
        done = 0
        with tmp.open("wb") as handle:
            for chunk in response.iter_bytes(CHUNK_SIZE):
                handle.write(chunk)
                done += len(chunk)
                if total:
                    print(f"\r    {done * 100 // total:3d} %", end="", flush=True)
        if total:
            print()

    tmp.replace(destination)
    return destination


def is_zip_asset(name: str, exclude: tuple[str, ...] = ZIP_EXCLUDE) -> bool:
    """Подходит ли имя ассета как zip-архив для Windows-сборки.

    Отсеивает openwrt/linux/macos/android/ios-сборки (подстроки из
    ``ZIP_EXCLUDE``), чтобы вместо ``zapret-vNN.zip`` не утащить, например,
    ``zapret-vNN-openwrt-embedded.zip``.
    """
    low = name.lower()
    return low.endswith(".zip") and not any(bad in low for bad in exclude)


def pick_asset_url(
    assets: list[dict], prefer: tuple[tuple[str, ...], ...] = ()
) -> str | None:
    """URL zip-ассета из списка ассетов GitHub (или None).

    ``prefer`` — кортеж альтернатив: ассет подходит, если в его имени есть все
    подстроки хотя бы одной альтернативы. Если альтернативы заданы, но
    подходящего ассета нет, возвращаем None — угадывать нельзя: первый .zip
    у byedpi это 32-битный ``i686-w64``, а у sing-box — ``SFM-*.dSYMs.zip``
    с отладочными символами. Без альтернатив берём первый .zip, не
    отфильтрованный как не-Windows.
    """
    candidates = [
        asset for asset in assets
        if is_zip_asset(str(asset.get("name") or "")) and asset.get("browser_download_url")
    ]
    if not prefer:
        return str(candidates[0]["browser_download_url"]) if candidates else None

    for asset in candidates:
        low = str(asset.get("name") or "").lower()
        if any(all(token in low for token in alternative) for alternative in prefer):
            return str(asset["browser_download_url"])
    return None


def resolve_latest_zip_url(
    repo: str, client: httpx.Client, prefer: tuple[tuple[str, ...], ...] = ()
) -> str | None:
    """Спрашивает GitHub API ``/releases/latest`` и возвращает URL zip-ассета.

    Так ссылка не устаревает: даже если зашитый ``releases/download/...``
    адрес отдаёт HTML-заглушку 404, актуальный ассет находится по тегу.
    """
    response = client.get(
        GITHUB_API.format(repo=repo),
        headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
    )
    response.raise_for_status()
    assets = response.json().get("assets") or []
    return pick_asset_url(assets, prefer)


def _cached_zip(cache_dir: Path, url: str) -> Path | None:
    """Путь к уже скачанному по ``url`` валидному zip (или None)."""
    path = cache_dir / url.rsplit("/", 1)[-1]
    if path.is_file() and zipfile.is_zipfile(path):
        return path
    return None


def obtain_archive(
    archive: Archive, cache_dir: Path, client: httpx.Client
) -> Path:
    """Возвращает путь к валидному zip-архиву в кэше, докачивая при надобности.

    Порядок такой:

    1. уже скачанный по прямому URL архив — переиспользуем без сети;
    2. для ``api_first`` (zapret, sing-box, ByeDPI) — ссылка из GitHub API
       ``/releases/latest``, чтобы всегда брать свежий тег движка;
    3. зашитый ``archive.url`` — он же fallback при ошибке API или если API
       отдал не тот ассет.

    Каждый кандидат проверяется на ``zipfile.is_zipfile``: HTML-страница 404
    в кэше не остаётся и не распаковывается.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)

    cached = _cached_zip(cache_dir, archive.url)
    if cached is not None:
        return cached

    # Кандидаты: api_first (zapret, sing-box, ByeDPI) спрашивает API первым,
    # остальные идут сначала прямым URL и в API — если он отдал не zip.
    api = ("api", archive.repo) if archive.repo else None
    direct = ("direct", archive.url)
    if api is None:
        candidates = [direct]
    elif archive.api_first:
        candidates = [api, direct]
    else:
        candidates = [direct, api]

    errors: list[str] = []
    tried: set[str] = set()
    for kind, source in candidates:
        try:
            if kind == "api":
                url = resolve_latest_zip_url(source, client, archive.prefer)
                if not url:
                    errors.append("github api: zip-ассет в /releases/latest не найден")
                    continue
            else:
                url = source
        except Exception as exc:  # noqa: BLE001 - опишем и пойдём дальше
            errors.append(f"{'github api' if kind == 'api' else 'прямой URL'}: {exc}")
            continue

        # API и зашитый URL часто указывают на один и тот же файл —
        # перекачивать его второй смысл не имеет.
        if url in tried:
            continue
        tried.add(url)

        path = _cached_zip(cache_dir, url)
        if path is not None:
            return path
        path = cache_dir / url.rsplit("/", 1)[-1]

        print(f"    {url}")
        try:
            download(url, path, client)
        except Exception as exc:  # noqa: BLE001
            path.unlink(missing_ok=True)
            errors.append(f"{url}: {exc}")
            continue

        if not path.is_file():
            # Файл исчез между записью и проверкой — его забрал антивирус
            # (карантин). Молчать об этом нельзя: без архива сборки не быть.
            errors.append(
                f"{url}: файл исчез сразу после скачивания — "
                f"похоже на карантин антивируса"
            )
            continue
        if zipfile.is_zipfile(path):
            return path
        path.unlink(missing_ok=True)
        errors.append(
            f"{url}: скачан не zip-архив (часто так выглядит карантин "
            f"антивируса вместо файла)"
        )

    raise RuntimeError(f"{archive.key}: " + "; ".join(errors))


def _in_folder(name: str, folder: str) -> bool:
    """Лежит ли ``name`` внутри ``folder``, даже под корневой папкой архива.

    Архивы GitHub почти всегда распаковываются в корневой каталог с версией
    (``zapret-v72.13/binaries/windows-x86_64/winws.exe``), поэтому сравнение
    ``name.startswith(folder + "/")`` всегда давало None. Ищем ``folder`` как
    отдельный сегмент пути в любом его месте — так подходит и путь с корневым
    каталогом, и путь без него. Слэши с обеих сторон отсекают похожие имена:
    ``binaries/windows-x86/`` не совпадёт с ``binaries/windows-x86_64/``.
    """
    needle = f"/{folder.strip('/')}/"
    return needle in f"/{name.strip('/')}"


def _wanted(name: str, archive: Archive) -> str | None:
    """Имя файла в bin/ для записи ``name`` из архива (или None).

    Учитывает, что архив может класть файл в подпапку (например,
    ``sing-box-1.14.11-windows-amd64/sing-box.exe``): сначала ищем точное
    совпадение по пути внутри архива, затем — по basename.
    """
    base = Path(name.replace("/", "\\")).name
    if archive.extra_members:
        hit = archive.extra_members.get(name) or archive.extra_members.get(base)
        if hit:
            return hit
    if archive.members:
        return archive.members.get(name) or archive.members.get(base)
    if archive.folder and not _in_folder(name, archive.folder):
        return None
    return base if base in archive.patterns else None


def is_pe_file(path: Path) -> bool:
    """PE-заголовок: первый файл начинается с магических байтов ``MZ``."""
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"MZ"
    except OSError:
        return False


def extract(archive_path: Path, archive: Archive, bin_dir: Path) -> list[Path]:
    """Распаковывает нужные файлы архива в ``bin_dir``. Возвращает пути."""
    written: list[Path] = []
    with zipfile.ZipFile(archive_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target_name = _wanted(info.filename, archive)
            if target_name is None:
                continue
            target = bin_dir / target_name
            with zf.open(info) as source, target.open("wb") as handle:
                shutil.copyfileobj(source, handle, CHUNK_SIZE)
            # .exe/.dll/.sys обязаны быть PE-файлами: иначе в bin/ лёг битый
            # или HTML-ответ вместо архива, и движок не запустится.
            if target.suffix.lower() in (".exe", ".dll", ".sys") and not is_pe_file(target):
                target.unlink(missing_ok=True)
                raise RuntimeError(
                    f"{archive.key}: {info.filename} не является PE-файлом (нет заголовка MZ)"
                )
            written.append(target)
            log.info("  %s -> %s", info.filename, target.name)
    return written


def fetch_one(
    archive: Archive,
    bin_dir: Path,
    cache_dir: Path,
    force: bool,
    proxy: str | None = None,
) -> list[Path]:
    """Качает и распаковывает один архив. Бросает исключение при ошибке."""
    wanted = [*archive.members.values(), *archive.extra_members.values()]
    missing = [name for name in wanted if not (bin_dir / name).is_file()]
    # Пропуск: member-архивы (sing-box, byedpi) и архивы с patterns
    # (zapret, WinDivert) — если всё нужное уже на диске, не перекачиваем.
    if not force and not missing and (archive.patterns or archive.members):
        have = all((bin_dir / pattern).is_file() for pattern in archive.patterns)
        if have:
            log.info("[skip] %s — уже на месте", archive.key)
            return []

    cache_path = cache_dir / archive.url.rsplit("/", 1)[-1]
    print(f"[{archive.key}] {archive.description}")

    with make_client(proxy) as client:
        cache_path = obtain_archive(archive, cache_dir, client)
    print(f"    кэш: {cache_path.name}")

    return extract(cache_path, archive, bin_dir)


# ----------------------------------------------------------------------
# Точка входа
# ----------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Скачивание бинарников NetOrchestrator")
    parser.add_argument("--bin-dir", type=Path, default=BIN_DIR, help="куда класть exe/dll/sys")
    parser.add_argument("--cache-dir", type=Path, default=BASE_DIR / ".cache" / "archives",
                        help="куда класть скачанные архивы")
    parser.add_argument("--only", action="append", choices=[a.key for a in ARCHIVES],
                        help="скачать только указанные архивы (можно повторить)")
    parser.add_argument("--force", action="store_true", help="перекачать даже то, что уже есть")
    parser.add_argument("--offline", action="store_true", help="только распаковать из кэша")
    parser.add_argument("--proxy", default=None,
                        help="прокси для GitHub (например http://127.0.0.1:7890)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)

    bin_dir: Path = args.bin_dir
    bin_dir.mkdir(parents=True, exist_ok=True)

    selected = [a for a in ARCHIVES if not args.only or a.key in args.only]

    failures: list[str] = []
    # Архивы независимы — качаем параллельно.
    with ThreadPoolExecutor(max_workers=min(4, len(selected))) as pool:
        futures = {
            pool.submit(
                fetch_one, archive, bin_dir, args.cache_dir, args.force, args.proxy
            ): archive
            for archive in selected
        }
        for future in as_completed(futures):
            archive = futures[future]
            try:
                written = future.result()
                if written:
                    print(f"    готово: {', '.join(p.name for p in written)}")
            except Exception as exc:  # noqa: BLE001 - отчитаемся по каждому
                failures.append(archive.key)
                print(f"    ОШИБКА {archive.key}: {exc}")

    print()
    expected = EXPECTED_BINARIES
    missing = [name for name in expected if not (bin_dir / name).is_file()]
    for name in expected:
        mark = "+" if (bin_dir / name).is_file() else "-"
        print(f"  [{mark}] bin/{name}")

    if failures:
        print(f"\nНе удалось скачать: {', '.join(failures)}")
        print(
            "Если архив исчез после скачивания — его забрал антивирус "
            "(карантин). Добавьте исключение на каталог проекта и повторите."
        )
        return 1
    if missing:
        # Жёсткая проверка: без всех шести файлов сборка бессмысленна.
        print(f"\nОШИБКА: отсутствуют бинарники: {', '.join(missing)}")
        return 1
    print("\nВсе бинарники на месте.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())