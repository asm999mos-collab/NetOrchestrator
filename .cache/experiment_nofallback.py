"""Поиск рабочей конфигурации DNS для случая БЕЗ fallback.

local-dns уже чиним (убираем detour, адрес и так IP 8.8.8.8).
Пробуем разные механизмы резолва доменного адреса remote-doh (cloudflare-dns.com).
"""
import copy
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.profiles import ProfileStore
from core.settings import SettingsStore
from core.singbox import BLOCK_TAG, DNS_TAG, LOCAL_DNS_TAG, TUN_TAG, build_config

BIN = ROOT / "bin" / "sing-box.exe"


def make_config(fallback_ready: bool, port: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        settings = SettingsStore(root / "settings.json")
        settings.load()
        store = ProfileStore(root / "profiles.json")
        store.load()
        settings.save(fallback_url="socks5://1.2.3.4:1080" if fallback_ready else "")
        config = build_config(store.all(), settings.value)
    config["inbounds"] = [i for i in config["inbounds"] if i["tag"] != TUN_TAG]
    for i in config["inbounds"]:
        if i["type"] == "mixed":
            i["listen_port"] = port
    return config


def strip_local_detour(cfg: dict) -> dict:
    for s in cfg["dns"]["servers"]:
        if s["tag"] == LOCAL_DNS_TAG:
            s.pop("detour", None)
    return cfg


def run_singbox(config: dict, label: str, duration: float = 0.8) -> bool:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False)
        p = fh.name
    try:
        proc = subprocess.Popen([str(BIN), "run", "-c", p],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(duration)
        alive = proc.poll() is None
        if alive:
            proc.terminate()
        try:
            _, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
        print(f"[{label}] {'ALIVE' if alive else f'DEAD(rc={proc.returncode})'}")
        if err and err.strip():
            for line in err.strip().splitlines()[:2]:
                print(f"      {line[:220]}")
        return alive
    finally:
        Path(p).unlink(missing_ok=True)


port = 22808
base = strip_local_detour(make_config(False, port))  # no fallback, local-dns без detour
print("=== NO-fallback, local-dns без detour ===")
print("  outbounds:", [o["tag"] for o in base["outbounds"]])


def variant(label, mutate):
    global port
    c = copy.deepcopy(base)
    mutate(c)
    run_singbox(c, label)
    port += 1


def set_doh(c, **fields):
    for s in c["dns"]["servers"]:
        if s["tag"] == DNS_TAG:
            s.pop("detour", None)
            s.update(fields)


variant("1 doh.domain_resolver=local-dns", lambda c: set_doh(c, domain_resolver=LOCAL_DNS_TAG))
variant("2 doh.server_resolver=local-dns", lambda c: set_doh(c, server_resolver=LOCAL_DNS_TAG))
variant("3 doh.detour=block", lambda c: set_doh(c, detour=BLOCK_TAG))
variant("4 direct.domain_resolver + doh.detour=direct",
        lambda c: (set_doh(c, detour="direct"),
                   [o.update(domain_resolver=LOCAL_DNS_TAG) for o in c["outbounds"] if o["tag"] == "direct"]))
variant("5 doh без detour/полей (baseline)", lambda c: set_doh(c))