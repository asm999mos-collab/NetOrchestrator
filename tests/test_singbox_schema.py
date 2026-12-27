"""Проверка конфига sing-box на соответствие схеме **1.14+**.

Здесь собраны регрессии на конкретные баги Stage-2:

* ``dns.rules`` не ссылается на необъявленные ``rule_set`` (``geosite-telegram``);
* DoH-резолвер не детурится в ``block``/``fallback`` (иначе цикл резолва);
* VLESS описан блоком ``transport``, а не ``network``/``ws_opts``;
* ``flow`` и ``tls.reality.short_id`` на своих местах;
* ``tun``-inbound появляется только при ``process_name``-маршрутах.

Регрессии sing-box 1.14 (FATAL на старте без них):

* ``route.default_domain_resolver`` обязателен и ссылается на тег из ``dns.servers``;
* ``dns.independent_cache`` удалён из схемы (deprecated в 1.14, удаление в 1.16);
* поле ``server`` в ``route.rules`` удалено (FATAL: unknown field) — резолв
  доменов задаётся записями ``dns.rules[].server``;
* в ``dns.servers`` нет ``"detour": "direct"`` (FATAL: detour to an empty
  direct outbound makes no sense) — DoH детурится только в ``fallback``,
  а без резервного outbound получает IP вместо доменного имени;
* сгенерированный конфиг проходит живую валидацию ``bin\\sing-box.exe check``
  и реально стартует командой ``bin\\sing-box.exe run``.
"""

from __future__ import annotations

import json
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from core.profiles import ENGINE_BYEDPI, ENGINE_SINGBOX, ENGINE_ZAPRET, ProfileStore
from core.settings import Settings, SettingsStore, parse_doh_url, parse_fallback_url
from core.singbox import (
    BLOCK_TAG,
    DNS_TAG,
    DIRECT_TAG,
    FALLBACK_TAG,
    LOCAL_DNS_TAG,
    MIXED_TAG,
    TUN_TAG,
    build_config,
    is_port_free,
)
from core.updater import RouteLists

#: Реальный бинарник движка — для живой валидации конфига через ``check``.
SINGBOX_BIN = Path(__file__).resolve().parent.parent / "bin" / "sing-box.exe"

VLESS_WS = (
    "vless://11111111-2222-3333-4444-555555555555@example.com:443"
    "?type=ws&security=reality&pbk=PUBLICKEY&sid=aabbccdd&sni=www.microsoft.com"
    "&fp=chrome&flow=xtls-rprx-vision&path=%2Fws&host=cdn.example.com#netorch"
)


class DnsSectionTest(unittest.TestCase):
    """Секция dns: никаких ссылок на необъявленные rule_set, DoH без цикла."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_no_undeclared_rule_set_in_dns_rules(self) -> None:
        config = build_config(self.store.all(), self.settings.value)
        for rule in config["dns"].get("rules", []):
            self.assertNotIn("geosite-telegram", str(rule.get("rule_set", "")))
            self.assertNotIn("geosite-", str(rule.get("rule_set", "")))

    def test_local_dns_has_no_detour(self) -> None:
        # sing-box 1.14+: direct-outbound пуст, детур в него — FATAL
        # "detour to an empty direct outbound makes no sense".
        for fallback in ("", "socks5://1.2.3.4:1080"):
            with self.subTest(fallback_url=fallback):
                self.settings.save(fallback_url=fallback)
                config = build_config(self.store.all(), self.settings.value)
                local = next(s for s in config["dns"]["servers"] if s["tag"] == LOCAL_DNS_TAG)
                self.assertNotIn("detour", local)

    def test_no_dns_server_detours_to_direct(self) -> None:
        # Регрессия на FATAL 1.14.11: детур в пустой direct-outbound.
        for fallback in ("", "socks5://1.2.3.4:1080"):
            with self.subTest(fallback_url=fallback):
                self.settings.save(fallback_url=fallback)
                config = build_config(self.store.all(), self.settings.value)
                for server in config["dns"]["servers"]:
                    self.assertNotEqual(server.get("detour"), DIRECT_TAG)

    def test_doh_detours_to_fallback_when_ready(self) -> None:
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        config = build_config(self.store.all(), self.settings.value)
        doh = next(s for s in config["dns"]["servers"] if s["tag"] == DNS_TAG)
        self.assertEqual(doh["detour"], FALLBACK_TAG)
        # Детур в block создал бы цикл резолва.
        self.assertNotEqual(doh["detour"], BLOCK_TAG)

    def test_doh_without_fallback_uses_ip_and_no_detour(self) -> None:
        # Без резервного outbound детура нет — значит нет и резолвера для
        # доменного имени: sing-box падает с "missing domain resolver for
        # domain server address". Подставляем IP.
        self.settings.save(fallback_url="")
        config = build_config(self.store.all(), self.settings.value)
        doh = next(s for s in config["dns"]["servers"] if s["tag"] == DNS_TAG)
        self.assertNotIn("detour", doh)
        self.assertEqual(doh["server"], "1.1.1.1")

    def test_doh_server_uses_111_fields(self) -> None:
        # Доменное имя сохраняется, когда его резолвит туннель (детур на fallback).
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        config = build_config(self.store.all(), self.settings.value)
        doh = next(s for s in config["dns"]["servers"] if s["tag"] == DNS_TAG)
        # В 1.11+ полный URL в «server» не принимается: хост и путь раздельно.
        self.assertEqual(doh["server"], "cloudflare-dns.com")
        self.assertEqual(doh["server_port"], 443)
        self.assertEqual(doh["path"], "/dns-query")
        self.assertNotIn("://", doh["server"])

    def test_parse_doh_url_custom(self) -> None:
        entry = parse_doh_url("https://dns.google/dns-query")
        self.assertEqual(
            entry,
            {"type": "https", "server": "dns.google", "server_port": 443, "path": "/dns-query"},
        )

    def test_dns_rules_use_explicit_domain_suffix(self) -> None:
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        profile = next(p for p in self.store.all() if p.name == "RuTracker")
        self.store.update(profile.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(profile.id, True)

        config = build_config(self.store.all(), self.settings.value)
        rules = config["dns"].get("rules", [])
        self.assertTrue(rules, "домены туннеля должны попадать в dns.rules")
        self.assertTrue(
            any("rutracker.org" in rule.get("domain_suffix", []) for rule in rules),
            "ожидаются явные domain_suffix вместо rule_set",
        )
        for rule in rules:
            self.assertNotIn("rule_set", rule)


class Schema114CompatTest(unittest.TestCase):
    """sing-box 1.14+: default_domain_resolver обязателен, independent_cache удалён."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_route_has_default_domain_resolver(self) -> None:
        config = build_config(self.store.all(), self.settings.value)
        resolver = config["route"].get("default_domain_resolver")
        self.assertIsNotNone(
            resolver,
            "sing-box 1.12+ требует route.default_domain_resolver, иначе FATAL в 1.14+",
        )
        server_tags = {s["tag"] for s in config["dns"]["servers"]}
        self.assertIn(
            resolver, server_tags,
            "default_domain_resolver должен быть тегом одного из dns.servers",
        )

    def test_default_domain_resolver_points_to_local_dns(self) -> None:
        config = build_config(self.store.all(), self.settings.value)
        self.assertEqual(config["route"]["default_domain_resolver"], LOCAL_DNS_TAG)

    def test_independent_cache_removed(self) -> None:
        # Поле deprecated в 1.14 (WARN) и будет удалено в 1.16 — его быть не должно.
        config = build_config(self.store.all(), self.settings.value)
        self.assertNotIn("independent_cache", config["dns"])

    def test_resolver_present_with_fallback_and_process_routes(self) -> None:
        # Поле обязательно во всех вариантах конфига: и с fallback, и с TUN.
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(telegram.id, True)

        config = build_config(self.store.all(), self.settings.value)
        self.assertEqual(config["route"]["default_domain_resolver"], LOCAL_DNS_TAG)
        self.assertNotIn("independent_cache", config["dns"])

    def test_route_rules_have_no_server_field(self) -> None:
        # Поле server в route.rules удалено в sing-box 1.14 (FATAL: unknown
        # field) — резолв доменов задаётся записями в dns.rules.
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(telegram.id, True)

        config = build_config(self.store.all(), self.settings.value)
        for rule in config["route"]["rules"]:
            self.assertNotIn("server", rule)
        # Резолв туннельных доменов по-прежнему идёт через DoH — в dns.rules.
        self.assertTrue(
            any(r.get("server") == DNS_TAG for r in config["dns"].get("rules", [])),
            "домены туннеля должны резолвиться через DoH в dns.rules",
        )


class SingBoxBinaryCheckTest(unittest.TestCase):
    """Живая валидация сгенерированного конфига реальным ``bin\\sing-box.exe check``."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_check(self, config: dict) -> subprocess.CompletedProcess:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as fh:
            json.dump(config, fh, ensure_ascii=False)
            path = Path(fh.name)
        try:
            return subprocess.run(
                [str(SINGBOX_BIN), "check", "-c", str(path)],
                capture_output=True,
                text=True,
                timeout=60,
            )
        finally:
            path.unlink(missing_ok=True)

    def _assert_clean(self, proc: subprocess.CompletedProcess) -> None:
        output = (proc.stdout or "") + (proc.stderr or "")
        self.assertEqual(proc.returncode, 0, f"sing-box check отклонил конфиг:\n{output}")
        self.assertNotIn("FATAL", output)
        self.assertNotIn("deprecated", output.lower())

    @unittest.skipUnless(SINGBOX_BIN.is_file(), "bin/sing-box.exe отсутствует на диске")
    def test_default_config_passes_binary_check(self) -> None:
        config = build_config(self.store.all(), self.settings.value)
        self._assert_clean(self._run_check(config))

    @unittest.skipUnless(SINGBOX_BIN.is_file(), "bin/sing-box.exe отсутствует на диске")
    def test_config_with_fallback_and_rulesets_passes_binary_check(self) -> None:
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(telegram.id, True)

        lists_dir = Path(self._tmp.name) / "lists"
        (lists_dir / "domains").mkdir(parents=True)
        (lists_dir / "domains" / "telegram.txt").write_text("telegram.org\n", encoding="utf-8")
        lists = RouteLists(domains={"telegram": lists_dir / "domains" / "telegram.txt"})

        config = build_config(
            self.store.all(), self.settings.value,
            lists=lists, ruleset_dir=Path(self._tmp.name) / "ruleset",
        )
        self._assert_clean(self._run_check(config))


class SingBoxBinaryRunTest(unittest.TestCase):
    """Живой старт ``bin\\sing-box.exe run`` на сгенерированном конфиге.

    ``check`` валидирует только схему и на детур в пустой direct-outbound
    не жалуется — обе ошибки (``detour to an empty direct outbound makes no
    sense`` и ``missing domain resolver for domain server address``)
    проявляются именно при старте сервиса. Поэтому поднимаем процесс и
    убеждаемся, что он живёт, а не падает в первые миллисекунды.
    """

    #: Сколько секунд процесс должен прожить, чтобы считаться поднявшимся.
    ALIVE_SECONDS = 0.6

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _free_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    def _assert_starts(self, config: dict) -> None:
        # Порт mixed-inbound берём свободный: на машине может работать
        # экземпляр приложения, уже занявший 10808.
        config["inbounds"][0]["listen_port"] = self._free_port()

        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as fh:
            json.dump(config, fh, ensure_ascii=False)
            path = Path(fh.name)

        proc = subprocess.Popen(
            [str(SINGBOX_BIN), "run", "-c", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(self.ALIVE_SECONDS)
            if proc.poll() is not None:
                self.fail(
                    "sing-box run завершился на старте "
                    f"(код {proc.returncode}):\n{(proc.stdout or '').read().strip()}"
                )
        finally:
            proc.terminate()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover - защита от зависания
                proc.kill()
                proc.communicate(timeout=10)
            path.unlink(missing_ok=True)

    @unittest.skipUnless(SINGBOX_BIN.is_file(), "bin/sing-box.exe отсутствует на диске")
    def test_config_without_fallback_starts(self) -> None:
        self.settings.save(fallback_url="")
        self._assert_starts(build_config(self.store.all(), self.settings.value))

    @unittest.skipUnless(SINGBOX_BIN.is_file(), "bin/sing-box.exe отсутствует на диске")
    def test_config_with_fallback_starts(self) -> None:
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        self._assert_starts(build_config(self.store.all(), self.settings.value))


class VlessOutboundTest(unittest.TestCase):
    """VLESS по схеме 1.11+: transport, flow, reality.short_id."""

    def test_transport_block_instead_of_network(self) -> None:
        outbound = parse_fallback_url(VLESS_WS)
        self.assertIsNotNone(outbound)
        self.assertIn("transport", outbound)
        self.assertEqual(outbound["transport"]["type"], "ws")
        self.assertEqual(outbound["transport"]["path"], "/ws")
        self.assertEqual(outbound["transport"]["headers"], {"Host": "cdn.example.com"})
        # Устаревшие поля схемы до 1.11 быть не должно.
        self.assertNotIn("network", outbound)
        self.assertNotIn("ws_opts", outbound)

    def test_flow_is_top_level(self) -> None:
        outbound = parse_fallback_url(VLESS_WS)
        self.assertEqual(outbound["flow"], "xtls-rprx-vision")

    def test_reality_short_id_and_utls(self) -> None:
        outbound = parse_fallback_url(VLESS_WS)
        reality = outbound["tls"]["reality"]
        self.assertTrue(reality["enabled"])
        self.assertEqual(reality["public_key"], "PUBLICKEY")
        self.assertEqual(reality["short_id"], "aabbccdd")
        self.assertEqual(outbound["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(outbound["tls"]["server_name"], "www.microsoft.com")

    def test_tcp_vless_has_no_transport_block(self) -> None:
        outbound = parse_fallback_url(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=a.b"
        )
        self.assertNotIn("transport", outbound)
        self.assertNotIn("flow", outbound)

    def test_grpc_transport(self) -> None:
        outbound = parse_fallback_url(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=grpc&serviceName=tcp"
        )
        self.assertEqual(outbound["transport"], {"type": "grpc", "service_name": "tcp"})

    def test_socks_and_ss_still_work(self) -> None:
        socks = parse_fallback_url("socks5://127.0.0.1:1080")
        self.assertEqual(socks["type"], "socks")
        self.assertEqual(socks["server_port"], 1080)

        ss = parse_fallback_url("ss://aes-256-gcm:secret@1.2.3.4:8388")
        self.assertEqual(ss["type"], "shadowsocks")
        self.assertEqual(ss["server"], "1.2.3.4")
        self.assertEqual(ss["server_port"], 8388)

    def test_unknown_scheme_returns_none(self) -> None:
        self.assertIsNone(parse_fallback_url("http://example.com"))
        self.assertIsNone(parse_fallback_url(""))

    def test_vless_flow_normalization(self) -> None:
        """sing-box 1.14 падает с FATAL при flow=xtls-rprx-vision-udp443.
        Парсер должен нормализовать его в xtls-rprx-vision."""
        url = "vless://uuid@1.2.3.4:443?security=reality&pbk=KEY&flow=xtls-rprx-vision-udp443"
        outbound = parse_fallback_url(url)
        self.assertEqual(outbound["flow"], "xtls-rprx-vision")

    def test_vless_unsupported_flow_rejected(self) -> None:
        """Парсер должен отклонять VLESS-ссылки с неподдерживаемыми flow."""
        url = "vless://uuid@1.2.3.4:443?security=reality&pbk=KEY&flow=unsupported-flow"
        with self.assertRaises(ValueError) as ctx:
            parse_fallback_url(url)
        self.assertIn("Unsupported VLESS flow", str(ctx.exception))

    def test_vless_unsupported_transport_rejected(self) -> None:
        """sing-box 1.14 отвергает type=xhttp/splithttp/kcp/quic."""
        for transport in ("xhttp", "splithttp", "kcp", "quic"):
            with self.subTest(transport=transport):
                url = f"vless://uuid@1.2.3.4:443?type={transport}"
                with self.assertRaises(ValueError) as ctx:
                    parse_fallback_url(url)
                self.assertIn("Unsupported VLESS transport", str(ctx.exception))

    def test_vless_unsupported_encryption_rejected(self) -> None:
        """sing-box 1.14 требует encryption=none или пустое значение."""
        url = "vless://uuid@1.2.3.4:443?encryption=aes-128-gcm"
        with self.assertRaises(ValueError) as ctx:
            parse_fallback_url(url)
        self.assertIn("Unsupported VLESS encryption", str(ctx.exception))

    def test_ss_unsupported_method_rejected(self) -> None:
        """Парсер должен отклонять устаревшие SS-шифры (cfb, ctr, rc4, ofb)."""
        import base64
        
        for method in ("aes-128-cfb", "aes-256-ctr", "rc4-md5", "aes-128-ofb"):
            with self.subTest(method=method):
                userinfo = base64.b64encode(f"{method}:password".encode()).decode()
                url = f"ss://{userinfo}@1.2.3.4:8388"
                with self.assertRaises(ValueError) as ctx:
                    parse_fallback_url(url)
                self.assertIn("Unsupported SS method", str(ctx.exception))

    def test_ss_supported_methods_accepted(self) -> None:
        """Парсер должен принимать AEAD / 2022 методы, поддерживаемые sing-box 1.14."""
        import base64
        
        supported = [
            "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"
        ]
        for method in supported:
            with self.subTest(method=method):
                userinfo = base64.b64encode(f"{method}:password".encode()).decode()
                url = f"ss://{userinfo}@1.2.3.4:8388"
                outbound = parse_fallback_url(url)
                self.assertEqual(outbound["method"], method)


class InboundTest(unittest.TestCase):
    """mixed всегда, tun — только когда есть маршруты по процессам."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _by_name(self, name: str):
        return next(p for p in self.store.all() if p.name == name)

    def test_mixed_inbound_always_present(self) -> None:
        config = build_config(self.store.all(), self.settings.value)
        mixed = config["inbounds"][0]
        self.assertEqual(mixed["type"], "mixed")
        self.assertEqual(mixed["tag"], MIXED_TAG)
        self.assertEqual(mixed["listen"], "127.0.0.1")
        self.assertEqual(mixed["listen_port"], 10808)

    def test_no_tun_without_processes(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.set_enabled(youtube.id, True)
        config = build_config(self.store.all(), self.settings.value)
        self.assertNotIn(TUN_TAG, [i["tag"] for i in config["inbounds"]])

    def test_tun_added_for_process_routing(self) -> None:
        # Не-Telegram профиль с процессами: Discord.exe -> process_name-маршрут.
        discord = self._by_name("Discord")
        self.store.update(discord.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(discord.id, True)

        from unittest import mock

        with mock.patch("core.singbox._is_admin", return_value=True):
            config = build_config(self.store.all(), self.settings.value)
        tun = next(i for i in config["inbounds"] if i["tag"] == TUN_TAG)
        self.assertEqual(tun["auto_route"], True)
        self.assertEqual(tun["strict_route"], False)
        self.assertEqual(tun["stack"], "system")

        rules = config["route"]["rules"]
        self.assertTrue(
            any("Discord.exe" in rule.get("process_name", []) for rule in rules),
            "процесс должен получить маршрут process_name",
        )

    def test_no_tun_for_telegram_profile(self) -> None:
        """Telegram-профиль не получает tun-inbound и process_name-маршрут:
        Telegram Desktop использует SOCKS5 127.0.0.1:10808 (mixed), а
        ip_cidr-правило уже направляет его трафик в туннель — одновременный
        tun и SOCKS5 вызывают петлю маршрутизации."""
        from unittest import mock

        telegram = self._by_name("Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(telegram.id, True)

        with mock.patch("core.singbox._is_admin", return_value=True):
            config = build_config(self.store.all(), self.settings.value)

        self.assertNotIn(TUN_TAG, [i["tag"] for i in config["inbounds"]])
        rules = config["route"]["rules"]
        self.assertFalse(
            any("Telegram.exe" in rule.get("process_name", []) for rule in rules),
            "Telegram-профиль не должен получать process_name-маршрут",
        )
        # Домены Telegram при этом всё равно маршрутизируются в туннель.
        self.assertTrue(
            any("telegram.org" in rule.get("domain_suffix", []) for rule in rules),
            "домены Telegram должны получить правило маршрута",
        )

    def test_no_tun_without_admin_rights(self) -> None:
        """TUN-inbound не добавляется без прав администратора (Windows)."""
        from unittest import mock
        from core.singbox import _is_admin

        discord = self._by_name("Discord")
        self.store.update(discord.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(discord.id, True)

        with mock.patch("core.singbox._is_admin", return_value=False):
            config = build_config(self.store.all(), self.settings.value)
            self.assertNotIn(TUN_TAG, [i["tag"] for i in config["inbounds"]])

        with mock.patch("core.singbox._is_admin", return_value=True):
            config = build_config(self.store.all(), self.settings.value)
            self.assertIn(TUN_TAG, [i["tag"] for i in config["inbounds"]])

    def test_zapret_profile_does_not_trigger_tun(self) -> None:
        youtube = self._by_name("YouTube / Браузер")
        self.store.update(youtube.id, active_engine=ENGINE_ZAPRET)
        self.store.set_enabled(youtube.id, True)
        config = build_config(self.store.all(), self.settings.value)
        self.assertNotIn(TUN_TAG, [i["tag"] for i in config["inbounds"]])


class RuleSetWiringTest(unittest.TestCase):
    """Базы апдейтера превращаются в локальные rule_set и правила маршрута."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.settings = SettingsStore(self.root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(self.root / "profiles.json")
        self.store.load()
        self.settings.save(fallback_url="socks5://1.2.3.4:1080")

        self.lists_dir = self.root / "lists"
        (self.lists_dir / "ipset").mkdir(parents=True)
        (self.lists_dir / "domains").mkdir(parents=True)
        (self.lists_dir / "ipset" / "ru-bypass.cidr").write_text(
            "# комментарий\n8.8.8.8\n1.1.1.0/24\n", encoding="utf-8"
        )
        (self.lists_dir / "domains" / "telegram.txt").write_text(
            "telegram.org\nt.me\n", encoding="utf-8"
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rule_sets_written_and_referenced(self) -> None:
        lists = RouteLists(
            ipset_files=[self.lists_dir / "ipset" / "ru-bypass.cidr"],
            domains={"telegram": self.lists_dir / "domains" / "telegram.txt"},
        )
        ruleset_dir = self.root / "ruleset"
        config = build_config(self.store.all(), self.settings.value, lists=lists, ruleset_dir=ruleset_dir)

        declarations = config["route"]["rule_set"]
        tags = {d["tag"] for d in declarations}
        self.assertIn("ipset-ru-bypass", tags)
        self.assertIn("domain-telegram", tags)
        for declaration in declarations:
            self.assertEqual(declaration["type"], "local")
            self.assertEqual(declaration["format"], "source")
            self.assertTrue(Path(declaration["path"]).is_file())

        rule_tags = {r.get("rule_set") for r in config["route"]["rules"]}
        self.assertIn("ipset-ru-bypass", rule_tags)
        self.assertIn("domain-telegram", rule_tags)

    def test_rule_set_files_contain_entries(self) -> None:
        import json

        lists = RouteLists(
            ipset_files=[self.lists_dir / "ipset" / "ru-bypass.cidr"],
            domains={"telegram": self.lists_dir / "domains" / "telegram.txt"},
        )
        ruleset_dir = self.root / "ruleset"
        build_config(self.store.all(), self.settings.value, lists=lists, ruleset_dir=ruleset_dir)

        ipset_doc = json.loads((ruleset_dir / "ipset-ru-bypass.json").read_text(encoding="utf-8"))
        self.assertEqual(ipset_doc["rules"][0]["ip_cidr"], ["8.8.8.8", "1.1.1.0/24"])

        domain_doc = json.loads((ruleset_dir / "domain-telegram.json").read_text(encoding="utf-8"))
        self.assertEqual(domain_doc["rules"][0]["domain_suffix"], ["telegram.org", "t.me"])

    def test_no_rule_sets_without_fallback(self) -> None:
        # Без резервного outbound базы не подключаются: маршрутировать некуда.
        self.settings.save(fallback_url="")
        lists = RouteLists(ipset_files=[self.lists_dir / "ipset" / "ru-bypass.cidr"])
        config = build_config(self.store.all(), self.settings.value, lists=lists)
        self.assertNotIn("rule_set", config["route"])


class PortCheckTest(unittest.TestCase):
    """is_port_free без SO_REUSEADDR: занятый порт должен определяться."""

    def test_busy_port_is_reported(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            self.assertFalse(is_port_free("127.0.0.1", port))

    def test_free_port_is_reported(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.assertTrue(is_port_free("127.0.0.1", port))

    def test_source_does_not_set_so_reuseaddr(self) -> None:
        """SO_REUSEADDR на Windows маскирует занятый порт — его быть не должно."""
        import inspect

        from core import singbox

        source = inspect.getsource(singbox.is_port_free)
        # Убираем docstring: он объясняет, почему этот флаг не используется.
        body = source.split('"""')[-1]
        self.assertNotIn("setsockopt", body)
        self.assertNotIn("SO_REUSEADDR", body)


class FallbackOutboundTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_vless_fallback_appears_in_outbounds(self) -> None:
        self.settings.save(fallback_url=VLESS_WS)
        profile = next(p for p in self.store.all() if p.name == "RuTracker")
        self.store.update(profile.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(profile.id, True)

        config = build_config(self.store.all(), self.settings.value)
        fallback = next(o for o in config["outbounds"] if o["tag"] == FALLBACK_TAG)
        self.assertEqual(fallback["type"], "vless")
        self.assertEqual(fallback["server"], "example.com")
        self.assertEqual(fallback["server_port"], 443)
        self.assertEqual(fallback["flow"], "xtls-rprx-vision")
        self.assertEqual(fallback["transport"]["type"], "ws")

    def test_byedpi_profile_routes_to_local_socks(self) -> None:
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_BYEDPI, local_port=10811)
        self.store.set_enabled(telegram.id, True)

        config = build_config(self.store.all(), self.settings.value)
        tags = {o["tag"] for o in config["outbounds"]}
        self.assertIn("byedpi-" + telegram.id[:6], tags)
        rules = config["route"]["rules"]
        self.assertTrue(
            any("api.telegram.org" in r.get("domain_suffix", []) for r in rules),
            "домены Telegram должны получить правило",
        )

    def test_settings_defaults(self) -> None:
        settings = Settings()
        self.assertTrue(settings.minimize_to_tray)
        self.assertTrue(settings.lists_auto_update)
        self.assertEqual(settings.github_mirror, "")
        self.assertEqual(settings.updater_proxy, "")


class TelegramIpCidrRouteTest(unittest.TestCase):
    """Telegram через SOCKS5 127.0.0.1:10808 шлёт MTProto на IP дата-центров
    без доменного имени — domain_suffix/process_name их не ловят. При
    готовом fallback добавляем ip_cidr-маршрут в туннель."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.settings = SettingsStore(root / "settings.json")
        self.settings.load()
        self.store = ProfileStore(root / "profiles.json")
        self.store.load()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_telegram_ip_cidr_rule_added_when_fallback_ready(self) -> None:
        from core.process_manager import TELEGRAM_DC_CIDRS

        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(telegram.id, True)

        config = build_config(self.store.all(), self.settings.value)
        rules = config["route"]["rules"]
        ip_cidr_rules = [r for r in rules if "ip_cidr" in r]
        self.assertTrue(ip_cidr_rules, "ожидаются ip_cidr-правила для Telegram")
        self.assertIn(list(TELEGRAM_DC_CIDRS), [r["ip_cidr"] for r in ip_cidr_rules])
        self.assertTrue(all(r["outbound"] == FALLBACK_TAG for r in ip_cidr_rules))

    def test_no_telegram_ip_cidr_without_fallback(self) -> None:
        from core.process_manager import TELEGRAM_DC_CIDRS

        self.settings.save(fallback_url="")
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(telegram.id, True)

        config = build_config(self.store.all(), self.settings.value)
        rules = config["route"]["rules"]
        ip_cidr_rules = [r for r in rules if "ip_cidr" in r]
        self.assertEqual(ip_cidr_rules, [], "без fallback ip_cidr-правила не добавляются")

    def test_telegram_ip_cidr_rule_before_direct_rules(self) -> None:
        """Правило ip_cidr с TELEGRAM_DC_CIDRS и FALLBACK_TAG должно идти
        раньше любых правил с outbound=direct, чтобы Telegram Desktop не
        уходил в direct по IP-адресам."""
        from core.process_manager import TELEGRAM_DC_CIDRS

        self.settings.save(fallback_url="socks5://1.2.3.4:1080")
        telegram = next(p for p in self.store.all() if p.name == "Telegram")
        self.store.update(telegram.id, active_engine=ENGINE_SINGBOX)
        self.store.set_enabled(telegram.id, True)

        config = build_config(self.store.all(), self.settings.value)
        rules = config["route"]["rules"]

        # Находим индекс ip_cidr-правила для Telegram
        tg_ip_cidr_idx = None
        for idx, rule in enumerate(rules):
            if "ip_cidr" in rule and list(TELEGRAM_DC_CIDRS) == rule["ip_cidr"]:
                tg_ip_cidr_idx = idx
                self.assertEqual(rule["outbound"], FALLBACK_TAG)
                break

        self.assertIsNotNone(tg_ip_cidr_idx, "правило ip_cidr для Telegram не найдено")

        # Все правила с outbound=direct должны идти после ip_cidr-правила
        for idx, rule in enumerate(rules):
            if rule.get("outbound") == DIRECT_TAG:
                self.assertGreater(
                    idx, tg_ip_cidr_idx,
                    f"правило direct на индексе {idx} идёт раньше ip_cidr-правила Telegram на {tg_ip_cidr_idx}"
                )


if __name__ == "__main__":
    unittest.main()