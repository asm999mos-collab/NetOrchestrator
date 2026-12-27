"""Тесты загрузчика бинарников: fallback по basename, MZ-заголовок, жёсткая проверка,
разрешение ссылки через GitHub API ``/releases/latest``."""

from __future__ import annotations

import tempfile
import unittest
import unittest.mock as mock
import zipfile
from pathlib import Path

from scripts.fetch_binaries import (
    ARCHIVES,
    QUIC_FAKE_NAME,
    TLS_FAKE_NAME,
    ZIP_EXCLUDE,
    _wanted,
    extract,
    fetch_one,
    is_pe_file,
    is_zip_asset,
    main,
    obtain_archive,
    pick_asset_url,
    resolve_latest_zip_url,
)

FAKE_PE = b"MZ" + b"\x00" * 62 + b"PE-ish payload"
FAKE_NOT_PE = b"<html>404 Not Found</html>"


def _archive_by_key(key: str):
    return next(a for a in ARCHIVES if a.key == key)


class WantedFallbackTest(unittest.TestCase):
    """_wanted должен находить файл и по полному пути, и по basename."""

    def test_members_exact_path(self) -> None:
        archive = _archive_by_key("sing-box")
        self.assertEqual(_wanted("sing-box.exe", archive), "sing-box.exe")

    def test_members_fallback_by_basename(self) -> None:
        # Реальный zip sing-box кладёт exe в подпапку с версией.
        archive = _archive_by_key("sing-box")
        self.assertEqual(
            _wanted("sing-box-1.14.11-windows-amd64/sing-box.exe", archive),
            "sing-box.exe",
        )

    def test_members_fallback_byedpi(self) -> None:
        archive = _archive_by_key("byedpi")
        self.assertEqual(
            _wanted("byedpi-17.3-x86_64-w64/ciadpi.exe", archive), "ciadpi.exe"
        )

    def test_quic_fake_found_by_basename_in_zapret(self) -> None:
        # FIX-2: quic_initial_www_google_com.bin ищется по basename
        # в любом месте архива zapret (вне folder/patterns).
        archive = _archive_by_key("zapret")
        self.assertEqual(
            _wanted("zapret-72.13/misc/quic_initial_www_google_com.bin", archive),
            QUIC_FAKE_NAME,
        )
        self.assertEqual(
            _wanted("quic_initial_www_google_com.bin", archive), QUIC_FAKE_NAME
        )

    def test_quic_fake_not_picked_from_other_archives(self) -> None:
        archive = _archive_by_key("sing-box")
        self.assertIsNone(_wanted("quic_initial_www_google_com.bin", archive))

    def test_unrelated_member_ignored(self) -> None:
        archive = _archive_by_key("sing-box")
        self.assertIsNone(_wanted("sing-box-1.14.11-windows-amd64/README.md", archive))


class FolderMatchingTest(unittest.TestCase):
    """FIX-3: архив zapret распаковывается в корневую папку с версией,
    поэтому ``folder`` должен находиться и под ней, и без неё."""

    def test_folder_under_root_version_dir(self) -> None:
        # Реальный путь в zapret-v72.13.zip.
        archive = _archive_by_key("zapret")
        for name in ("winws.exe", "WinDivert.dll", "WinDivert64.sys",
                     "cygwin1.dll", "mdig.exe", "ip2net.exe"):
            self.assertEqual(
                _wanted(f"zapret-v72.13/binaries/windows-x86_64/{name}", archive),
                name,
                name,
            )

    def test_folder_without_root_dir_still_works(self) -> None:
        archive = _archive_by_key("zapret")
        self.assertEqual(
            _wanted("binaries/windows-x86_64/winws.exe", archive), "winws.exe"
        )

    def test_32bit_folder_not_matched(self) -> None:
        # windows-x86 (32 бита) не должен подходить под windows-x86_64.
        archive = _archive_by_key("zapret")
        self.assertIsNone(
            _wanted("zapret-v72.13/binaries/windows-x86/winws.exe", archive)
        )
        self.assertIsNone(
            _wanted("zapret-v72.13/binaries/windows-x86/WinDivert32.sys", archive)
        )

    def test_files_outside_folder_ignored(self) -> None:
        archive = _archive_by_key("zapret")
        self.assertIsNone(_wanted("zapret-v72.13/nfq/windows/windivert.h", archive))
        self.assertIsNone(_wanted("zapret-v72.13/README.md", archive))

    def test_windivert_folder_with_root(self) -> None:
        archive = _archive_by_key("windivert")
        self.assertEqual(
            _wanted("WinDivert-2.2.2-A/x64/WinDivert64.sys", archive), "WinDivert64.sys"
        )


class ExtractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.bin_dir = root / "bin"
        self.bin_dir.mkdir()
        self.zip_path = root / "test.zip"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_zip(self, members: dict[str, bytes]) -> None:
        with zipfile.ZipFile(self.zip_path, "w") as zf:
            for name, data in members.items():
                zf.writestr(name, data)

    def test_extract_from_subfolder(self) -> None:
        self._make_zip({"sing-box-1.14.11-windows-amd64/sing-box.exe": FAKE_PE})
        written = extract(self.zip_path, _archive_by_key("sing-box"), self.bin_dir)
        self.assertEqual([p.name for p in written], ["sing-box.exe"])
        self.assertTrue((self.bin_dir / "sing-box.exe").is_file())
        self.assertEqual((self.bin_dir / "sing-box.exe").read_bytes(), FAKE_PE)

    def test_extract_rejects_non_pe_exe(self) -> None:
        self._make_zip({"byedpi-17.3-x86_64-w64/ciadpi.exe": FAKE_NOT_PE})
        with self.assertRaises(RuntimeError) as ctx:
            extract(self.zip_path, _archive_by_key("byedpi"), self.bin_dir)
        self.assertIn("MZ", str(ctx.exception))
        # Битый файл не остаётся в bin/.
        self.assertFalse((self.bin_dir / "ciadpi.exe").exists())

    def test_extract_rejects_non_pe_sys(self) -> None:
        # FIX-2: .sys (WinDivert64.sys) тоже обязан быть PE-файлом:
        # HTML-ответ вместо архива не должен попадать в bin/.
        self._make_zip({"x64/WinDivert64.sys": FAKE_NOT_PE})
        with self.assertRaises(RuntimeError) as ctx:
            extract(self.zip_path, _archive_by_key("windivert"), self.bin_dir)
        self.assertIn("MZ", str(ctx.exception))
        self.assertFalse((self.bin_dir / "WinDivert64.sys").exists())

    def test_extract_accepts_pe_sys(self) -> None:
        self._make_zip({"x64/WinDivert64.sys": FAKE_PE})
        written = extract(self.zip_path, _archive_by_key("windivert"), self.bin_dir)
        self.assertEqual([p.name for p in written], ["WinDivert64.sys"])
        self.assertTrue((self.bin_dir / "WinDivert64.sys").is_file())

    def test_extract_quic_fake_from_zapret(self) -> None:
        # FIX-2: quic_initial_www_google_com.bin распаковывается в bin/.
        self._make_zip({
            "zapret-72.13/binaries/windows-x86_64/quic_initial_www_google_com.bin": b"\x00" * 32,
        })
        written = extract(self.zip_path, _archive_by_key("zapret"), self.bin_dir)
        self.assertEqual([p.name for p in written], [QUIC_FAKE_NAME])
        self.assertTrue((self.bin_dir / QUIC_FAKE_NAME).is_file())

    def test_extract_zapret_from_versioned_root(self) -> None:
        # FIX-3: реальная структура zapret-v72.13.zip — всё внутри
        # zapret-v72.13/; 64-битные бинарники обязаны распаковаться,
        # 32-битные (windows-x86) — нет.
        self._make_zip({
            "zapret-v72.13/binaries/windows-x86_64/winws.exe": FAKE_PE,
            "zapret-v72.13/binaries/windows-x86_64/WinDivert.dll": FAKE_PE,
            "zapret-v72.13/binaries/windows-x86_64/WinDivert64.sys": FAKE_PE,
            "zapret-v72.13/binaries/windows-x86_64/cygwin1.dll": FAKE_PE,
            "zapret-v72.13/binaries/windows-x86/winws.exe": FAKE_PE,
            "zapret-v72.13/binaries/windows-x86/WinDivert32.sys": FAKE_PE,
            "zapret-v72.13/files/fake/quic_initial_www_google_com.bin": b"\x00" * 32,
        })
        written = extract(self.zip_path, _archive_by_key("zapret"), self.bin_dir)
        names = sorted(p.name for p in written)
        self.assertEqual(
            names,
            sorted(["winws.exe", "WinDivert.dll", "WinDivert64.sys",
                    "cygwin1.dll", QUIC_FAKE_NAME]),
        )
        for name in ("winws.exe", "WinDivert.dll", "WinDivert64.sys"):
            self.assertTrue((self.bin_dir / name).is_file(), name)
        # 32-битный WinDivert32.sys в bin/ не попал.
        self.assertFalse((self.bin_dir / "WinDivert32.sys").exists())


class IsPeFileTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_mz_header_detected(self) -> None:
        path = self.root / "ok.exe"
        path.write_bytes(FAKE_PE)
        self.assertTrue(is_pe_file(path))

    def test_non_pe_rejected(self) -> None:
        path = self.root / "bad.exe"
        path.write_bytes(FAKE_NOT_PE)
        self.assertFalse(is_pe_file(path))

    def test_missing_file_is_not_pe(self) -> None:
        self.assertFalse(is_pe_file(self.root / "nope.exe"))


class FetchOneSkipTest(unittest.TestCase):
    """FIX-2: уже скачанные бинарники не перекачиваются заново.

    Условие пропуска: ``not force and not missing and (patterns or members)``
    — покрывает и member-архивы (sing-box, byedpi), и patterns-архивы (zapret).
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.bin_dir = root / "bin"
        self.bin_dir.mkdir()
        self.cache_dir = root / "cache"
        self.cache_dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _no_network(self):
        """Любое обращение к сети в тесте пропуска — ошибка."""
        import unittest.mock as mock

        return mock.patch(
            "scripts.fetch_binaries.httpx.Client",
            side_effect=AssertionError("сеть не должна вызываться при skip"),
        )

    def test_member_archive_skipped_when_present(self) -> None:
        # sing-box.exe на диске → member-архив пропускается без сети.
        (self.bin_dir / "sing-box.exe").write_bytes(FAKE_PE)
        with self._no_network():
            written = fetch_one(_archive_by_key("sing-box"), self.bin_dir, self.cache_dir, False)
        self.assertEqual(written, [])

    def test_member_archive_skipped_for_byedpi(self) -> None:
        (self.bin_dir / "ciadpi.exe").write_bytes(FAKE_PE)
        with self._no_network():
            written = fetch_one(_archive_by_key("byedpi"), self.bin_dir, self.cache_dir, False)
        self.assertEqual(written, [])

    def test_patterns_archive_skipped_when_all_present(self) -> None:
        # Все patterns zapret + quic/tls fake-файлы на месте → skip.
        for name in ("winws.exe", "WinDivert.dll", "WinDivert64.sys",
                     "cygwin1.dll", "mdig.exe", "ip2net.exe", QUIC_FAKE_NAME, TLS_FAKE_NAME):
            (self.bin_dir / name).write_bytes(FAKE_PE)
        with self._no_network():
            written = fetch_one(_archive_by_key("zapret"), self.bin_dir, self.cache_dir, False)
        self.assertEqual(written, [])

    def test_patterns_archive_not_skipped_when_quic_fake_missing(self) -> None:
        # FIX-2: если quic_initial_www_google_com.bin отсутствует,
        # zapret-архив не пропускается — добираем файл из кэша.
        for name in ("winws.exe", "WinDivert.dll", "WinDivert64.sys",
                     "cygwin1.dll", "mdig.exe", "ip2net.exe"):
            (self.bin_dir / name).write_bytes(FAKE_PE)
        cache_file = self.cache_dir / "zapret-v72.13.zip"
        with zipfile.ZipFile(cache_file, "w") as zf:
            zf.writestr(
                f"zapret-72.13/binaries/windows-x86_64/{QUIC_FAKE_NAME}", b"\x00" * 32
            )
        written = fetch_one(_archive_by_key("zapret"), self.bin_dir, self.cache_dir, False)
        self.assertEqual([p.name for p in written], [QUIC_FAKE_NAME])
        self.assertTrue((self.bin_dir / QUIC_FAKE_NAME).is_file())

    def test_force_re_downloads_even_when_present(self) -> None:
        # --force отключает skip: архив берётся из кэша и распаковывается.
        (self.bin_dir / "sing-box.exe").write_bytes(FAKE_PE)
        cache_file = self.cache_dir / "sing-box-1.14.11-windows-amd64.zip"
        with zipfile.ZipFile(cache_file, "w") as zf:
            zf.writestr("sing-box-1.14.11-windows-amd64/sing-box.exe", FAKE_PE)
        written = fetch_one(_archive_by_key("sing-box"), self.bin_dir, self.cache_dir, True)
        self.assertEqual([p.name for p in written], ["sing-box.exe"])


class MainStrictCheckTest(unittest.TestCase):
    """main() обязан вернуть 1, если не все 5 файлов появились в bin/."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.bin_dir = root / "bin"
        self.cache_dir = root / "cache"
        self.cache_dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_returns_one_when_files_missing(self) -> None:
        # Подкладываем в кэш валидный zip sing-box, чтобы не ходить в сеть.
        cache_file = self.cache_dir / "sing-box-1.14.11-windows-amd64.zip"
        with zipfile.ZipFile(cache_file, "w") as zf:
            zf.writestr("sing-box-1.14.11-windows-amd64/sing-box.exe", FAKE_PE)

        code = main([
            "--bin-dir", str(self.bin_dir),
            "--cache-dir", str(self.cache_dir),
            "--only", "sing-box",
        ])
        self.assertEqual(code, 1)
        # sing-box распакован, но остальные 4 файла отсутствуют.
        self.assertTrue((self.bin_dir / "sing-box.exe").is_file())

    def test_returns_zero_when_all_present(self) -> None:
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        for name in ("winws.exe", "WinDivert.dll", "WinDivert64.sys",
                     "ciadpi.exe", "sing-box.exe", QUIC_FAKE_NAME):
            (self.bin_dir / name).write_bytes(FAKE_PE)
        # sing-box не пропускает fetch_one по наличию файлов (patterns пуст),
        # поэтому кладём валидный zip в кэш — сеть не нужна.
        cache_file = self.cache_dir / "sing-box-1.14.11-windows-amd64.zip"
        with zipfile.ZipFile(cache_file, "w") as zf:
            zf.writestr("sing-box-1.14.11-windows-amd64/sing-box.exe", FAKE_PE)
        code = main([
            "--bin-dir", str(self.bin_dir),
            "--cache-dir", str(self.cache_dir),
            "--only", "sing-box",
        ])
        self.assertEqual(code, 0)


class IsZipAssetTest(unittest.TestCase):
    """is_zip_asset отсекает не-Windows ассеты и всё, что не zip."""

    def test_plain_zip_accepted(self) -> None:
        self.assertTrue(is_zip_asset("zapret-v72.13.zip"))

    def test_openwrt_and_linux_rejected(self) -> None:
        for name in ("zapret-v72.13-openwrt-embedded.zip", "zapret-v72.13-linux.zip"):
            self.assertFalse(is_zip_asset(name), name)

    def test_non_zip_rejected(self) -> None:
        for name in ("sha256sum.txt", "zapret-v72.13.tar.gz", "SFA-1.14.11.apk"):
            self.assertFalse(is_zip_asset(name), name)

    def test_exclude_list_covers_windows_irrelevant(self) -> None:
        for token in ("-openwrt", "-linux", "-macos", "-android", "-ios"):
            self.assertIn(token, ZIP_EXCLUDE)


class PickAssetUrlTest(unittest.TestCase):
    """pick_asset_url выбирает именно тот zip, который нужен Windows-сборке."""

    @staticmethod
    def _asset(name: str) -> dict:
        return {"name": name, "browser_download_url": f"https://example.test/{name}"}

    def test_first_zip_without_prefer(self) -> None:
        assets = [self._asset("sha256sum.txt"), self._asset("zapret-v72.13.zip")]
        self.assertEqual(
            pick_asset_url(assets), "https://example.test/zapret-v72.13.zip"
        )

    def test_byedpi_picks_x86_64_not_i686(self) -> None:
        # Реальный порядок ассетов byedpi: i686-w64.zip идёт раньше x86_64-w64.zip.
        assets = [
            self._asset("byedpi-17.3-i686-w64.zip"),
            self._asset("byedpi-17.3-x86_64-w64.zip"),
        ]
        self.assertEqual(
            pick_asset_url(assets, (("x86_64", "w64"), ("x86_64", "win"))),
            "https://example.test/byedpi-17.3-x86_64-w64.zip",
        )

    def test_singbox_picks_windows_amd64_not_dsyms(self) -> None:
        # Реальный порядок: SFM-*.dSYMs.zip и legacy-сборки идут раньше.
        assets = [
            self._asset("SFM-1.14.11.dSYMs.zip"),
            self._asset("sing-box-1.14.11-windows-386.zip"),
            self._asset("sing-box-1.14.11-windows-amd64-legacy-windows-7.zip"),
            self._asset("sing-box-1.14.11-windows-amd64.zip"),
        ]
        self.assertEqual(
            pick_asset_url(assets, (("windows-amd64.zip",),)),
            "https://example.test/sing-box-1.14.11-windows-amd64.zip",
        )

    def test_no_guessing_when_prefer_unmatched(self) -> None:
        # Лучше None (и fallback на зашитый URL), чем чужой архив.
        assets = [self._asset("SFM-1.14.11.dSYMs.zip")]
        self.assertIsNone(pick_asset_url(assets, (("windows-amd64.zip",),)))

    def test_empty_assets(self) -> None:
        self.assertIsNone(pick_asset_url([]))


class ResolveLatestZipUrlTest(unittest.TestCase):
    """resolve_latest_zip_url ходит в /releases/latest и достаёт browser_download_url."""

    class _Client:
        class _Response:
            def __init__(self, payload: dict) -> None:
                self._payload = payload

            def raise_for_status(self) -> None:
                pass

            def json(self) -> dict:
                return self._payload

        def __init__(self, payload: dict) -> None:
            self.payload = payload
            self.urls: list[str] = []

        def get(self, url: str, headers: dict | None = None) -> "_Client._Response":
            self.urls.append(url)
            return self._Response(self.payload)

    def test_returns_asset_url_and_calls_api(self) -> None:
        client = self._Client({"assets": [
            {"name": "sha256sum.txt"},
            {"name": "zapret-v72.13.zip",
             "browser_download_url": "https://example.test/zapret-v72.13.zip"},
        ]})
        url = resolve_latest_zip_url("bol-van/zapret", client)
        self.assertEqual(url, "https://example.test/zapret-v72.13.zip")
        self.assertEqual(
            client.urls, ["https://api.github.com/repos/bol-van/zapret/releases/latest"]
        )

    def test_missing_assets_returns_none(self) -> None:
        self.assertIsNone(resolve_latest_zip_url("hufrea/byedpi", self._Client({})))


class ObtainArchiveFallbackTest(unittest.TestCase):
    """obtain_archive: API первым для api_first, зашитый URL — fallback при сбое."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.cache_dir = root / "cache"
        self.cache_dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _zip_bytes(self) -> bytes:
        import io

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr("payload.txt", b"x")
        return buffer.getvalue()

    def _fake_download(self, good_urls: set[str]):
        """Подменяет download: good_urls получают zip, остальные — HTML 404."""
        import unittest.mock as mock

        payload = self._zip_bytes()

        def _download(url: str, destination: Path, client) -> Path:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload if url in good_urls else FAKE_NOT_PE)
            return destination

        return mock.patch("scripts.fetch_binaries.download", side_effect=_download)

    def test_api_used_first_for_zapret(self) -> None:
        archive = _archive_by_key("zapret")
        api_url = "https://example.test/zapret-v99.99.zip"
        client = mock_client_with_assets([
            {"name": "zapret-v99.99.zip", "browser_download_url": api_url},
        ])
        with self._fake_download({api_url}):
            path = obtain_archive(archive, self.cache_dir, client)
        self.assertEqual(path.name, "zapret-v99.99.zip")
        self.assertTrue(path.is_file())
        # Зашитый v72.13-URL не запрашивали вовсе.
        self.assertNotIn("v72.13", path.name)

    def test_falls_back_to_baked_url_when_api_fails(self) -> None:
        archive = _archive_by_key("sing-box")
        good = archive.url

        class _BrokenClient:
            def get(self, url, headers=None):
                raise RuntimeError("API 403 rate limit")

        with self._fake_download({good}):
            path = obtain_archive(archive, self.cache_dir, _BrokenClient())
        self.assertEqual(path.name, good.rsplit("/", 1)[-1])

    def test_falls_back_when_direct_url_returns_html(self) -> None:
        # Прямой URL отдал 404-страницу → берём архив из API.
        archive = _archive_by_key("byedpi")
        api_url = "https://example.test/byedpi-17.3-x86_64-w64.zip"
        client = mock_client_with_assets([
            {"name": "byedpi-17.3-i686-w64.zip",
             "browser_download_url": "https://example.test/byedpi-17.3-i686-w64.zip"},
            {"name": "byedpi-17.3-x86_64-w64.zip", "browser_download_url": api_url},
        ])
        with self._fake_download({api_url}):
            path = obtain_archive(archive, self.cache_dir, client)
        self.assertEqual(path.name, "byedpi-17.3-x86_64-w64.zip")

    def test_raises_when_everything_is_html(self) -> None:
        archive = _archive_by_key("windivert")
        with self._fake_download(set()):
            with self.assertRaises(RuntimeError) as ctx:
                obtain_archive(archive, self.cache_dir, mock_client_with_assets([]))
        self.assertIn("windivert", str(ctx.exception))
        # Мусор от 404 не остаётся в кэше.
        self.assertEqual(list(self.cache_dir.iterdir()), [])

    def test_reports_antivirus_quarantine(self) -> None:
        # Архив «скачался», но к проверке его уже забрал антивирус:
        # сообщение обязано объяснять причину, а не просто «не zip».
        archive = _archive_by_key("zapret")

        def _vanishing(url: str, destination: Path, client) -> Path:
            return destination  # файл так и не создан

        with mock.patch("scripts.fetch_binaries.download", side_effect=_vanishing):
            with self.assertRaises(RuntimeError) as ctx:
                obtain_archive(archive, self.cache_dir, mock_client_with_assets([]))
        self.assertIn("карантин", str(ctx.exception))

    def test_cached_zip_reused_without_network(self) -> None:
        archive = _archive_by_key("sing-box")
        cached = self.cache_dir / archive.url.rsplit("/", 1)[-1]
        with zipfile.ZipFile(cached, "w") as zf:
            zf.writestr("sing-box-1.14.11-windows-amd64/sing-box.exe", FAKE_PE)

        class _NoNetwork:
            def get(self, url, headers=None):
                raise AssertionError("сеть не нужна: архив уже в кэше")

        self.assertEqual(obtain_archive(archive, self.cache_dir, _NoNetwork()), cached)


def mock_client_with_assets(assets: list[dict]):
    """Клиент, отвечающий на /releases/latest заготовленным списком ассетов."""

    class _Response:
        def raise_for_status(self) -> None:
            pass

        def json(self) -> dict:
            return {"assets": assets}

    class _Client:
        def get(self, url, headers=None):
            return _Response()

    return _Client()


if __name__ == "__main__":
    unittest.main()
