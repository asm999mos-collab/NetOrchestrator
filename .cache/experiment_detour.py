"""Эксперимент: какие комбинации detour у DNS-серверов реально стартуют в sing-box 1.14.11.

Гоняем `sing-box run -c <tmp>` на ~0.8с и смотрим, жив ли процесс и что в stderr.
TUN-inbound убираем (требует admin), mixed-порт каждый раз уникальный.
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
from core.singbox import DNS_TAG, FALLBACK_TAG, LOCAL_DNS_TAG, TUN_TAG, build_config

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
    # TUN требует admin — в эксперименте не нужен.
    config["inbounds"] = [i for i in config["inbounds"] if i["tag"] != TUN_TAG]
    for i in config["inbounds"]:
        if i["type"] == "mixed":
            i["listen_port"] = port
    return config


def patch_detour(cfg: dict, doh, local) -> dict:
    for s in cfg["dns"]["servers"]:
        if s["tag"] == DNS_TAG:
            s.pop("detour", None)
            if doh is not None:
                s["detour"] = doh
        elif s["tag"] == LOCAL_DNS_TAG:
            s.pop("detour", None)
            if local is not None:
                s["detour"] = local
    return cfg


def run_singbox(config: dict, label: str, duration: float = 0.8) -> bool:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
        json.dump(config, fh, ensure_ascii=False)
        p = fh.name
    try:
        proc = subprocess.Popen(
            [str(BIN), "run", "-c", p],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(duration)
        alive = proc.poll() is None
        if alive:
            proc.terminate()
        try:
            _, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
        status = "ALIVE" if alive else f"DEAD(rc={proc.returncode})"
        print(f"[{label}] {status}")
        if err and err.strip():
            for line in err.strip().splitlines()[:3]:
                print(f"      {line[:220]}")
        return alive
    finally:
        Path(p).unlink(missing_ok=True)


port = 21808
for fallback_ready in (True, False):
    fr = "fallback" if fallback_ready else "NO-fallback"
    base = make_config(fallback_ready, port)
    print(f"=== {fr} ===")
    print("  outbounds:", [o["tag"] for o in base["outbounds"]])

    run_singbox(patch_detour(copy.deepcopy(base), "direct", "direct"), f"{fr}: doh=direct  local=direct")
    port += 1
    if fallback_ready:
        run_singbox(patch_detour(copy.deepcopy(base), FALLBACK_TAG, "direct"), f"{fr}: doh=fallback local=direct")
        port += 1
        run_singbox(patch_detour(copy.deepcopy(base), FALLBACK_TAG, None), f"{fr}: doh=fallback local=none  ")
        port += 1
    run_singbox(patch_detour(copy.deepcopy(base), None, "direct"), f"{fr}: doh=none    local=direct")
    port += 1
    run_singbox(patch_detour(copy.deepcopy(base), None, None), f"{fr}: doh=none    local=none  ")
    port += 1