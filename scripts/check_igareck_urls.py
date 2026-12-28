"""Одноразовая проверка: 5 прямых URL igareck отдают HTTP 200 и парсятся."""
import sys
sys.path.insert(0, ".")
import httpx
from core.free_nodes import extract_node_links, is_censored_region_node
from core.settings import parse_fallback_url

URLS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS_WEAK_DPI_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt",
]

ok_all = True
with httpx.Client(timeout=15.0, follow_redirects=True) as client:
    for url in URLS:
        try:
            r = client.get(url)
            r.raise_for_status()
        except Exception as exc:
            print(f"FAIL {url}: {exc}")
            ok_all = False
            continue
        links = extract_node_links(r.text)
        parsed = 0
        vmess = 0
        for link in links:
            if link.lower().startswith("vmess://"):
                vmess += 1
            try:
                if parse_fallback_url(link) is not None:
                    parsed += 1
            except Exception:
                pass
        print(f"OK {url.split('/')[-1]}: HTTP {r.status_code}, links={len(links)}, parsed={parsed}, vmess={vmess}")
        if not links:
            ok_all = False

print("ALL OK" if ok_all else "SOME FAILED")
sys.exit(0 if ok_all else 1)
