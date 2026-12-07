#!/usr/bin/env python3
"""
Собирает sub.json для Happ: несколько мульти-прокси (балансировщик leastPing)
из серверов нескольких публичных подписок.
Только стандартная библиотека Python 3.9+.
"""
import base64
import json
import os
import re
import sys
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

BRAND = "vlessforu"
# Профили подписок: файл, макс. серверов в группе, макс. в «Автовыборе», интервал проверки пинга.
PROFILES = [
    {"file": "sub.json", "max_group": 100, "auto_max": 150, "probe": "3m"},
]
UA = "Happ/2.7.0"

SOURCES = {
    "vlessforu": "https://sub.vlessfo.ru/vlessforu/working_configs.txt",
    "akres": "https://github.com/theakres/VPN/raw/main/all",
    # JSON-подписка (массив готовых xray-конфигов) — все её серверы идут в КНДР
    "pozor": "https://pozor.bond/sub/aeryxvpn",
    # base64-список ссылок — пополняет «сломанные» страны (см. PATCHED)
    "tgmansion": "https://tgmansion.fun/sub/4a37e8e90b4f8331",
    "cezmega": (
        "https://raw.githubusercontent.com/4harbediayartem-cmd/CEZMEGA/refs/heads/main/"
        "%D0%A6%D0%B5%D0%B7%D0%B0%D1%80%D1%8C%20%D0%9B%D1%83%D1%87%D1%88%D0%B8%D0%B9%20"
        "%D0%B1%D1%8B%D1%81%D1%82%D1%80%D1%8B%D0%B9%20%D0%B2%D0%BF%D0%BD"
    ),
}

# --------------------------------------------------------------------------
# Определение страны / LTE
# --------------------------------------------------------------------------
FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")
KEYWORDS = {
    "NL": ["netherlands", "amsterdam", "нидерланд", "голланд"],
    "DE": ["germany", "frankfurt", "германи"],
    "GB": ["united kingdom", "great britain", "london", "великобритан", "англия"],
    "RU": ["russia", "россия", "россии"],
    "PL": ["poland", "польша", "польши"],
    "FI": ["finland", "финлянд"],
    "US": ["united states", "сша"],
    "CZ": ["czech", "чехия"],
    "EE": ["estonia", "эстония"],
    "FR": ["france", "франция"],
    "AT": ["austria", "австрия"],
    "SE": ["sweden", "швеция"],
    "LV": ["latvia", "латвия"],
    "LT": ["lithuania", "литва"],
    "TR": ["turkey", "турция"],
    "KZ": ["kazakhstan", "казахстан"],
}


def country(name: str) -> str:
    m = FLAG_RE.findall(name)
    if m:
        return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m[-1])
    low = name.lower()
    for cc, words in KEYWORDS.items():
        if any(w in low for w in words):
            return cc
    return ""


def is_jammer(s) -> bool:
    """«Глушилки» — серверы с таким словом в названии (в основном из tgmansion)."""
    n = s["name"].lower()
    return "глушил" in n or "jammer" in n


def is_lte(s) -> bool:
    n = s["name"].lower()
    return "lte" in n or "5g" in n or "лте" in n


# --------------------------------------------------------------------------
# Группы (мульти-прокси): (название, источник, фильтр, (номер части, всего частей))
# --------------------------------------------------------------------------
AUTO_NAME = "🌐 Автовыбор"          # общий мульти-прокси из обычных серверов
LTE_AUTO_NAME = "🇪🇺 Автовыбор LTE"  # общий мульти-прокси из всех LTE-серверов
ALL = ["vlessforu", "akres", "cezmega"]  # собираем из всех источников сразу

# Итого в списке 15 подписок: 1 автовыбор + 8 стран (включая КНДР) + 1 автовыбор LTE + 5 LTE
COUNTRY_SLOTS = 8
# Порядок дополнительных стран зафиксирован (как в списке Happ) и не зависит от числа серверов.
# Остальные дополнительные страны могут занять только свободные места после этих.
FIXED_EXTRA = ["US", "PL", "FI"]
LTE_COUNT = 5


def flag(cc: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc)


def in_country(cc: str):
    return lambda s: not is_lte(s) and s["cc"] == cc


# Основные страны — всегда впереди, если есть серверы
MAIN = [("NL", "Нидерланды"), ("DE", "Германия"), ("GB", "Великобритания")]
# Остальные страны добирают свободные места: у кого серверов больше, тот выше (минимум 2 сервера)
EXTRA = [
    ("FI", "Финляндия"), ("SE", "Швеция"), ("PL", "Польша"), ("US", "США"),
    ("FR", "Франция"), ("LV", "Латвия"), ("EE", "Эстония"), ("LT", "Литва"),
    ("TR", "Турция"), ("CH", "Швейцария"), ("AT", "Австрия"), ("KZ", "Казахстан"),
    ("CA", "Канада"), ("SG", "Сингапур"), ("ES", "Испания"), ("RO", "Румыния"),
    ("AE", "ОАЭ"), ("BG", "Болгария"), ("CZ", "Чехия"), ("IT", "Италия"),
]

# Группы, в которых не было рабочих серверов, пополняем серверами из tgmansion (они идут первыми)
PATCHED = {"DE", "GB", "RU", "US", "PL", "FI"}


def src_for(cc: str) -> list:
    return ["tgmansion"] + ALL if cc in PATCHED else ALL


GROUPS = []
for cc, name in MAIN:
    GROUPS.append({"name": f"{flag(cc)} {name}", "src": src_for(cc), "flt": in_country(cc),
                   "kind": "main", "min": 1})
GROUPS.append({"name": "🇷🇺 Россия", "src": ["tgmansion", "akres"],
               "flt": lambda s: s.get("source") == "akres" or s["cc"] == "RU",
               "kind": "main", "min": 1})
for cc, name in EXTRA:
    GROUPS.append({"name": f"{flag(cc)} {name}", "src": src_for(cc), "flt": in_country(cc),
                   "kind": "extra", "min": 2, "cc": cc})
# КНДР — по приколу: сюда попадают ВСЕ серверы из подписки pozor.bond (любые страны)
GROUPS.append({"name": "🇰🇵 КНДР", "src": ["pozor"], "flt": lambda s: True,
               "kind": "joke", "min": 1})
# LTE — внизу списка: все LTE-серверы делятся поровну на LTE_COUNT групп
for i in range(LTE_COUNT):
    g = {"name": f"🇪🇺 LTE {i + 1}", "src": ALL, "flt": is_lte, "part": (i, LTE_COUNT),
         "kind": "lte", "min": 1}
    if i == 0:  # в LTE 1 дополнительно (и они же остаются в своих странах) идут все «глушилки»
        g["always"] = is_jammer
        g["always_src"] = ["tgmansion"]
    GROUPS.append(g)

# --------------------------------------------------------------------------
# Загрузка
# --------------------------------------------------------------------------
SCHEMES = ("vless://", "vmess://", "trojan://")


def b64d(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=40) as r:
        return r.read().decode("utf-8", "ignore")


def extract_links(text: str):
    lines = [l.strip() for l in text.splitlines()]
    if not any(l.lower().startswith(SCHEMES) for l in lines):
        try:  # вся подписка может быть в base64
            lines = [l.strip() for l in b64d(text).splitlines()]
        except Exception:
            pass
    return [l for l in lines if l.lower().startswith(SCHEMES)]


# --------------------------------------------------------------------------
# Парсинг ссылок в outbound'ы Xray
# --------------------------------------------------------------------------
def stream_settings(q: dict) -> dict:
    net = q.get("type") or "tcp"
    if net in ("raw", "none"):
        net = "tcp"
    sec = q.get("security") or "none"
    ss = {"network": net, "security": sec}

    if sec == "tls":
        t = {
            "serverName": q.get("sni") or q.get("host") or "",
            "fingerprint": q.get("fp") or "chrome",
        }
        if q.get("alpn"):
            t["alpn"] = [a for a in q["alpn"].split(",") if a]
        if q.get("allowInsecure") == "1" or q.get("insecure") == "1":
            t["allowInsecure"] = True
        ss["tlsSettings"] = t
    elif sec == "reality":
        ss["realitySettings"] = {
            "serverName": q.get("sni", ""),
            "fingerprint": q.get("fp") or "chrome",
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", ""),
        }

    if net == "ws":
        ss["wsSettings"] = {
            "path": q.get("path") or "/",
            "headers": {"Host": q.get("host") or q.get("sni") or ""},
        }
    elif net == "grpc":
        g = {"serviceName": q.get("serviceName", ""), "multiMode": q.get("mode") == "multi"}
        if q.get("authority"):
            g["authority"] = q["authority"]
        ss["grpcSettings"] = g
    elif net == "xhttp":
        x = {
            "path": q.get("path") or "/",
            "host": q.get("host") or "",
            "mode": q.get("mode") or "auto",
        }
        if q.get("extra"):
            try:
                x["extra"] = json.loads(q["extra"])
            except Exception:
                pass
        ss["xhttpSettings"] = x
    elif net == "httpupgrade":
        ss["httpupgradeSettings"] = {"path": q.get("path") or "/", "host": q.get("host") or ""}
    return ss


def parse_vless(link: str):
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    user = {"id": u.username, "encryption": q.get("encryption") or "none"}
    if q.get("flow"):
        user["flow"] = q["flow"]
    out = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]},
        "streamSettings": stream_settings(q),
    }
    return unquote(u.fragment), out


def parse_trojan(link: str):
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    if not q.get("security"):
        q["security"] = "tls"
    out = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": u.hostname, "port": u.port,
                                  "password": unquote(u.username or "")}]},
        "streamSettings": stream_settings(q),
    }
    return unquote(u.fragment), out


def parse_vmess(link: str):
    body, _, frag = link[len("vmess://"):].partition("#")
    d = json.loads(b64d(body))
    net = d.get("net") or "tcp"
    q = {
        "type": net,
        "security": "tls" if d.get("tls") == "tls" else "none",
        "sni": d.get("sni") or d.get("host") or "",
        "host": d.get("host") or "",
        "fp": d.get("fp") or "",
        "alpn": d.get("alpn") or "",
        "path": d.get("path") or "/",
        "serviceName": d.get("path") or "",
    }
    out = {
        "protocol": "vmess",
        "settings": {"vnext": [{
            "address": d["add"],
            "port": int(d["port"]),
            "users": [{"id": d["id"], "alterId": int(d.get("aid") or 0),
                       "security": d.get("scy") or "auto"}],
        }]},
        "streamSettings": stream_settings(q),
    }
    return unquote(frag) or d.get("ps", ""), out


def parse_link(link: str):
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vless":
            name, out = parse_vless(link)
        elif scheme == "vmess":
            name, out = parse_vmess(link)
        elif scheme == "trojan":
            name, out = parse_trojan(link)
        else:
            return None
        return {"name": name, "cc": country(name), "out": out}
    except Exception as e:
        print(f"[skip] {link[:60]}... ({e})", file=sys.stderr)
        return None


def load_json_servers(text: str):
    """Подписка в формате JSON: массив xray-конфигов. Берём все outbound'ы с тегом proxy*."""
    data = json.loads(text)
    if isinstance(data, dict):
        data = [data]
    seen, result = set(), []
    for cfg in data:
        if not isinstance(cfg, dict):
            continue
        for o in cfg.get("outbounds", []):
            if not str(o.get("tag", "")).startswith("proxy"):
                continue
            out = {k: v for k, v in o.items() if k != "tag"}
            key = json.dumps(out, sort_keys=True)
            if key in seen:
                continue
            seen.add(key)
            result.append({"name": str(cfg.get("remarks", "")), "cc": "", "out": out})
    return result


def load_servers(text: str):
    if text.lstrip()[:1] in ("[", "{"):
        try:
            return load_json_servers(text)
        except Exception as e:
            print(f"[!] JSON не разобрался: {e}", file=sys.stderr)
    seen, result = set(), []
    for link in extract_links(text):
        s = parse_link(link)
        if not s:
            continue
        key = json.dumps(s["out"], sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        result.append(s)
    return result


# --------------------------------------------------------------------------
# Сборка мульти-прокси
# --------------------------------------------------------------------------
def build_config(remarks: str, outbounds: list, probe: str = "1m") -> dict:
    for i, o in enumerate(outbounds, 1):
        o["tag"] = f"proxy-{i}"
    return {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"]},
        "inbounds": [
            {"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
             "settings": {"udp": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
            {"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
        ],
        "outbounds": outbounds + [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "observatory": {
            "subjectSelector": ["proxy-"],
            "probeUrl": "https://www.gstatic.com/generate_204",
            "probeInterval": probe,
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [{
                "tag": "balancer",
                "selector": ["proxy-"],
                "strategy": {"type": "leastPing"},
                "fallbackTag": "proxy-1",
            }],
            "rules": [{"type": "field", "inboundTag": ["socks", "http"], "balancerTag": "balancer"}],
        },
    }


def pool(loaded: dict, srcs: list):
    """Объединяет серверы из нескольких источников без дублей."""
    seen, out = set(), []
    for n in srcs:
        for sv in loaded.get(n) or []:
            key = json.dumps(sv["out"], sort_keys=True)
            if key not in seen:
                seen.add(key)
                out.append(sv)
    return out, any(loaded.get(n) is not None for n in srcs)


def count_proxies(cfg: dict) -> int:
    return sum(1 for o in cfg["outbounds"] if str(o.get("tag", "")).startswith("proxy-"))


def dedupe_pool(items: list, limit: int) -> list:
    """Копии серверов из нескольких групп без дублей — для общих автовыборов."""
    seen, out = set(), []
    for it in items:
        for o in it["outs"] or []:
            key = json.dumps(o, sort_keys=True)
            if key not in seen:
                seen.add(key)
                out.append(json.loads(key))
    return out[:limit]


def build_profile(profile: dict, loaded: dict):
    out_file = profile["file"]
    max_group, auto_max, probe = profile["max_group"], profile["auto_max"], profile["probe"]
    try:
        with open(out_file, encoding="utf-8") as f:
            prev = {c["remarks"]: c for c in json.load(f)}
    except Exception:
        prev = {}

    items = []
    for g in GROUPS:
        servers, available = pool(loaded, g["src"])
        chosen = []
        if available:
            chosen = [sv for sv in servers if g["flt"](sv)]
            if g.get("part"):
                chosen = chosen[g["part"][0]::g["part"][1]]
            if g.get("always"):
                extra, _ = pool(loaded, g["always_src"])
                extra = [sv for sv in extra if g["always"](sv)]
                have = {json.dumps(sv["out"], sort_keys=True) for sv in extra}
                chosen = extra + [sv for sv in chosen
                                  if json.dumps(sv["out"], sort_keys=True) not in have]
            if not chosen and g.get("fallback"):
                fb, _ = pool(loaded, g["fallback"])
                chosen = fb[::-1]
            chosen = chosen[:max_group]
        if available and chosen and len(chosen) >= g["min"]:
            outs = [json.loads(json.dumps(sv["out"])) for sv in chosen]  # свои копии
            items.append({"kind": g["kind"], "name": g["name"], "size": len(outs),
                          "cc": g.get("cc"), "outs": outs, "cfg": None})
            print(f"[+] {out_file} | {g['name']}: {len(outs)}")
        elif not available and g["name"] in prev:  # источники недоступны — прошлая версия
            cfg = prev[g["name"]]
            items.append({"kind": g["kind"], "name": g["name"], "size": count_proxies(cfg),
                          "cc": g.get("cc"), "outs": None, "cfg": cfg})
            print(f"[=] {out_file} | {g['name']}: оставил прошлую версию")
        else:
            print(f"[-] {out_file} | {g['name']}: мало серверов, пропуск")

    def by(kind):
        return [it for it in items if it["kind"] == kind]

    # страны: основные, затем самые «богатые» дополнительные; КНДР занимает одно из мест
    jokes = by("joke")
    slots = max(COUNTRY_SLOTS - len(jokes), 0)
    countries = by("main")[:slots]
    extras = by("extra")
    fixed = [it for c in FIXED_EXTRA for it in extras if it["cc"] == c]
    rest = sorted((it for it in extras if it not in fixed), key=lambda it: -it["size"])
    countries += (fixed + rest)[:max(slots - len(countries), 0)]
    lte = by("lte")

    # общие автовыборы считаем ДО сборки конфигов (пока у серверов нет тегов)
    auto = dedupe_pool(countries, auto_max)
    lte_auto = dedupe_pool(lte, auto_max)

    def make(it):
        return it["cfg"] or build_config(it["name"], it["outs"], probe)

    result = []
    if auto:
        result.append(build_config(AUTO_NAME, auto, probe))
    elif AUTO_NAME in prev:
        result.append(prev[AUTO_NAME])
    result += [make(it) for it in countries + jokes]
    if lte_auto:
        result.append(build_config(LTE_AUTO_NAME, lte_auto, probe))
    elif LTE_AUTO_NAME in prev:
        result.append(prev[LTE_AUTO_NAME])
    result += [make(it) for it in lte]

    if not result:
        print(f"[!] {out_file}: нечего записывать, файл не тронут", file=sys.stderr)
        return

    with open(out_file, "w", encoding="utf-8") as f:
        f.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(f"[ok] {out_file}: подписок в списке — {len(result)}")


def main():
    loaded = {}
    for name, url in SOURCES.items():
        try:
            loaded[name] = load_servers(fetch(url))
            for sv in loaded[name]:
                sv["source"] = name
            print(f"[ok] {name}: {len(loaded[name])} серверов")
        except Exception as e:
            print(f"[!] {name}: не загрузился ({e})", file=sys.stderr)
            loaded[name] = None

    for profile in PROFILES:
        build_profile(profile, loaded)


if __name__ == "__main__":
    main()
