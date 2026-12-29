#!/usr/bin/env python3
"""
Собирает подписку для Happ из списка источников в config.json.

Один общий список всех серверов: запись «Авто выбор» (первая) и полные одинаковые копии
под остальными названиями из config.json -> names. Пишет output/<имя-репо>.json.
Только стандартная библиотека Python 3.9+.
"""
import base64
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, unquote, urlparse

# Файл назван по репозиторию, как в образце: output/<repo>.json (в Actions имя берётся из GITHUB_REPOSITORY)
_CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
_CFG = json.load(open(_CFG_PATH, encoding="utf-8"))
_REPO = (os.environ.get("GITHUB_REPOSITORY", "").split("/")[-1]
         or os.path.basename(os.path.dirname(os.path.abspath(__file__))))
OUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output", f"{_REPO}.json")
PROBE = _CFG.get("probe", "5m")
UA = "Happ/2.7.0"

# Источники обрабатываются независимо друг от друга.
_HERE = os.path.dirname(os.path.abspath(__file__))
SOURCES = {}
for _i, _s in enumerate(_CFG["sources"], 1):
    _host = (urlparse(_s["url"]).hostname or "src").replace(".", "_")
    SOURCES[f"{_host}_{_i}"] = _s["url"]

AUTO_NAME = _CFG.get("auto_name", "🚀 Авто выбор")
# Прежние названия записей. Каждая — полная копия «Авто выбор». Порядок и названия можно править здесь.
OLD_NAMES = _CFG.get("names", [])

# Домены, которые идут напрямую и через российский DNS (как в образце xray.json)
RU_DIRECT = """
geosite:private geosite:category-ru domain:2gis.ru domain:2gis.com domain:ads.x5.ru domain:aif.ru
domain:aeroflot.ru domain:alfabank.ru domain:avito.ru domain:avito.st domain:beeline.ru
domain:burgerkingrus.ru domain:dellin.ru domain:drive2.ru domain:dzen.ru domain:flypobeda.ru
domain:forbes.ru domain:gazeta.ru domain:gazprombank.ru domain:gismeteo.ru domain:gosuslugi.ru
domain:hh.ru domain:kontur.ru domain:kontur.host domain:kp.ru domain:kuper.ru domain:lenta.ru
domain:mail.ru domain:max.ru domain:megamarket.ru domain:megamarket.tech domain:megafon.ru
domain:moex.com domain:motivtelecom.ru domain:ozon.ru domain:pervye.ru domain:psbank.ru
domain:rambler.ru domain:rambler-co.ru domain:rbc.ru domain:reg.ru domain:reviews.2gis.com
domain:rg.ru domain:ria.ru domain:ruwiki.ru domain:rustore.ru domain:rutube.ru domain:rzd.ru
domain:sirena-travel.ru domain:sravni.ru domain:t-j.ru domain:t2.ru domain:tank-online.com
domain:taximaxim.ru domain:tbank-online.com domain:imgsmail.ru domain:ok.ru domain:yadro.ru
domain:tildaapi.com domain:tns-counter.ru domain:trvl.yandex.net domain:tutu.ru domain:vk.com
domain:vk.ru domain:vkvideo.ru domain:vtb.ru domain:x5.ru domain:ya.ru domain:yandex.ru
domain:yandex.net domain:yandex.com domain:yastatic.net domain:yandexcloud.net
domain:wildberries.ru domain:wbbasket.ru domain:wb.ru domain:oneme.app domain:oneme.ru
domain:mycdn.me domain:vkuser.net domain:yastatic.ru domain:voskhod.ru domain:apptracer.ru
domain:pochta.ru domain:cdek.ru domain:s7.ru domain:nalog.gov.ru domain:nalog.ru domain:cbr.ru
domain:kinopoisk.ru domain:ivi.ru domain:okko.tv domain:premier.one domain:vkusvill.ru
domain:magnit.ru domain:perekrestok.ru domain:5ka.ru domain:1c.ru domain:auchan.ru
domain:metro-cc.ru domain:citydrive.ru full:go.yandex full:ru.ruwiki.ru
domain:xn--90acagbhgpca7c8c7f.xn--p1ai domain:xn--80ajghhoc2aj1c8b.xn--p1ai
domain:xn--90aivcdt6dxbc.xn--p1ai domain:xn--b1aew.xn--p1ai
""".split()
TAG = "srv-"  # префикс тегов серверов, как в образце

# --------------------------------------------------------------------------
# Загрузка
# --------------------------------------------------------------------------
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://")


def b64d(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", "ignore")


def extract_links(text: str):
    """Возвращает (поддерживаемые ссылки, Counter непонятых схем вроде hysteria2)."""
    lines = [l.strip() for l in text.splitlines()]
    if not any("://" in l for l in lines):
        try:  # вся подписка может быть в base64
            lines = [l.strip() for l in b64d(text).splitlines()]
        except Exception:
            pass
    links = [l for l in lines if l.lower().startswith(SCHEMES)]
    skipped = Counter(l.split("://", 1)[0].lower() for l in lines
                      if "://" in l and not l.lower().startswith(SCHEMES))
    return links, skipped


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
        g = {"serviceName": q.get("serviceName", "")}
        if q.get("mode") == "multi":
            g["multiMode"] = True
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


def parse_ss(link: str):
    main, _, frag = link[len("ss://"):].partition("#")
    main, _, query = main.partition("?")
    if "plugin=" in query:
        raise ValueError("ss с plugin не поддерживается")
    if "@" in main:
        userinfo, _, hostport = main.rpartition("@")
        creds = unquote(userinfo)
        if ":" not in creds:  # method:password закодированы в base64
            creds = b64d(userinfo)
    else:  # вся строка method:password@host:port в base64
        creds, _, hostport = b64d(main).rpartition("@")
    method, _, password = creds.partition(":")
    host, _, port = hostport.rstrip("/").rpartition(":")
    out = {
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": host.strip("[]"), "port": int(port),
                                  "method": method, "password": password}]},
    }
    return unquote(frag), out


def parse_hysteria2(link: str):
    """hysteria2://auth@host:port?sni=..&obfs=salamander&obfs-password=..#name -> hysteria-outbound Xray."""
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    auth = unquote(u.username or "")
    if u.password:
        auth += ":" + unquote(u.password)
    hs = {"version": 2, "auth": auth}
    if q.get("obfs") == "salamander" and q.get("obfs-password"):
        hs["udpmask"] = [{"type": "salamander", "settings": {"password": q["obfs-password"]}}]
    tls = {"serverName": q.get("sni") or u.hostname, "alpn": ["h3"]}
    out = {
        "protocol": "hysteria",
        "settings": {"address": u.hostname, "port": u.port, "version": 2},
        "streamSettings": {"network": "hysteria", "security": "tls",
                           "hysteriaSettings": hs, "tlsSettings": tls},
    }
    return unquote(u.fragment), out


def parse_link(link: str):
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vless":
            name, out = parse_vless(link)
        elif scheme == "vmess":
            name, out = parse_vmess(link)
        elif scheme == "trojan":
            name, out = parse_trojan(link)
        elif scheme == "ss":
            name, out = parse_ss(link)
        elif scheme in ("hysteria2", "hy2"):
            name, out = parse_hysteria2(link)
        else:
            return None
        return {"name": name, "out": out}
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
            if not str(o.get("tag", "")).startswith(("proxy", TAG)):
                continue
            out = {k: v for k, v in o.items() if k != "tag"}
            key = json.dumps(out, sort_keys=True)
            if key in seen:
                continue
            seen.add(key)
            result.append({"name": str(cfg.get("remarks", "")), "out": out})
    return result


def load_servers(text: str):
    """Возвращает (серверы источника, Counter пропущенного)."""
    if text.lstrip()[:1] in ("[", "{"):
        try:
            return load_json_servers(text), Counter()
        except Exception as e:
            print(f"[!] JSON не разобрался: {e}", file=sys.stderr)
    links, skipped = extract_links(text)
    seen, result = set(), []
    for link in links:
        s = parse_link(link)
        if not s:
            skipped["не разобрано"] += 1
            continue
        key = json.dumps(s["out"], sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        result.append(s)
    return result, skipped


# --------------------------------------------------------------------------
# Сборка записи (структура — как в образце xray.json)
# --------------------------------------------------------------------------
def build_config(remarks: str, outbounds: list, probe: str = "5m") -> dict:
    for i, o in enumerate(outbounds):
        o["tag"] = f"{TAG}{i}"
    return {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {"dns.adguard-dns.com": "94.140.14.14", "77.88.8.8": "77.88.8.8",
                      "domain:googleapis.cn": "googleapis.com"},
            "queryStrategy": "UseIP",
            "servers": [
                "https://dns.adguard-dns.com/dns-query",
                {"address": "https://dns.adguard-dns.com/dns-query", "domains": ["geosite:telegram"]},
                {"address": "https://77.88.8.8/dns-query", "domains": list(RU_DIRECT)},
            ],
        },
        "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 10000}],
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]},
        }],
        "outbounds": outbounds + [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "observatory": {
            "subjectSelector": [TAG],
            "probeUrl": "http://www.gstatic.com/generate_204",
            "probeInterval": probe,
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [{"tag": "auto", "selector": [TAG],
                           "strategy": {"type": "leastPing"}, "fallbackTag": f"{TAG}0"}],
            "rules": [
                {"type": "field", "ip": ["94.140.14.14"], "port": "443", "balancerTag": "auto"},
                {"type": "field", "ip": ["77.88.8.8"], "port": "443", "outboundTag": "direct"},
                {"type": "field", "domain": ["geosite:telegram"], "balancerTag": "auto"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
                {"type": "field", "domain": list(RU_DIRECT), "outboundTag": "direct"},
                {"type": "field", "ip": ["geoip:private", "10.0.0.0/8", "172.16.0.0/12",
                                         "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4",
                                         "255.255.255.255"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
            ],
        },
        "policy": {
            "levels": {"8": {"connIdle": 300, "downlinkOnly": 1, "handshake": 4, "uplinkOnly": 1}},
            "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True},
        },
        "stats": {},
    }


# --------------------------------------------------------------------------
# Объединение, проверка, запись
# --------------------------------------------------------------------------
def key_of(out: dict) -> str:
    return json.dumps(out, sort_keys=True)


INSECURE = set()  # серверы, у которых в исходной ссылке было allowInsecure (ядро Xray его больше не принимает)


def strip_insecure(out: dict) -> bool:
    """Удаляет tlsSettings.allowInsecure (в новых версиях Xray из-за него конфиг не запускается)."""
    tls = (out.get("streamSettings") or {}).get("tlsSettings")
    if isinstance(tls, dict) and "allowInsecure" in tls:
        return bool(tls.pop("allowInsecure"))
    return False


names_of = {}


def collect(loaded: dict) -> list:
    """Все серверы всех источников в одном списке. Убираются только точные дубликаты."""
    seen, outs = set(), []
    for name in SOURCES:
        for sv in loaded.get(name, []):
            o = sv["out"]
            if strip_insecure(o):
                INSECURE.add(key_of(o))
            k = key_of(o)
            if k not in seen:
                seen.add(k)
                outs.append(o)
            names_of[k] = sv.get("name", "")
    return outs


def previous_outbounds() -> list:
    """Серверы из прошлого «Автовыбора» — чтобы не терять их, если источник временно недоступен."""
    try:
        with open(OUT_FILE, encoding="utf-8") as f:
            data = json.load(f)
            cfg = next((c for c in data if c.get("remarks") == AUTO_NAME), data[0])
        return [{k: v for k, v in o.items() if k != "tag"} for o in cfg["outbounds"]
                if str(o.get("tag", "")).startswith(("proxy-", TAG))]
    except Exception:
        return []


def proxies_of(cfg: dict) -> list:
    return [key_of({k: v for k, v in o.items() if k != "tag"})
            for o in cfg["outbounds"] if str(o.get("tag", "")).startswith(TAG)]


def verify_groups(result: list, names: list):
    """Внутри каждой записи серверы одинаковые по определению пула; проверяем структуру и названия."""
    problems = []
    got = [c.get("remarks") for c in result]
    if not got or got[0] != AUTO_NAME:
        problems.append("первой должна быть запись «Авто выбор»")
    if any(g not in names for g in got):
        problems.append("есть запись с неизвестным названием")
    for c in result:
        if not proxies_of(c):
            problems.append(f"«{c.get('remarks')}» без серверов")
        for field in ("dns", "inbounds", "outbounds", "routing", "observatory"):
            if field not in c:
                problems.append(f"«{c.get('remarks')}»: нет поля {field}")
    if "allowInsecure" in json.dumps(result):
        problems.append("в файле остался allowInsecure")
    if problems:
        sys.exit("[!] Проверка не пройдена, файл не тронут:\n  " + "\n  ".join(problems))
    json.loads(json.dumps(result, ensure_ascii=False))


def verify(result: list, total: int):
    """Если что-то не так — файл не записывается."""
    names = [AUTO_NAME] + OLD_NAMES
    problems = []
    if not isinstance(result, list) or any(not isinstance(c, dict) for c in result):
        problems.append("JSON должен быть плоским массивом объектов")
    elif [c.get("remarks") for c in result] != names:
        problems.append("названия или порядок записей не совпали (Автовыбор должен быть первым)")
    else:
        base = proxies_of(result[0])
        if len(base) != total:
            problems.append(f"в Автовыборе {len(base)} серверов, собрано {total}")
        for c in result:
            if proxies_of(c) != base:
                problems.append(f"«{c['remarks']}» отличается от Автовыбора")
            for field in ("dns", "inbounds", "outbounds", "routing", "observatory"):
                if field not in c:
                    problems.append(f"«{c['remarks']}»: нет поля {field}")
    if "allowInsecure" in json.dumps(result):
        problems.append("в файле остался allowInsecure (новое ядро Xray его не принимает)")
    if problems:
        sys.exit("[!] Проверка не пройдена, файл не тронут:\n  " + "\n  ".join(problems))
    json.loads(json.dumps(result, ensure_ascii=False))  # корректность JSON


def endpoint(out: dict):
    """(адрес, порт) сервера, если его можно проверить по TCP; для hysteria (UDP) и прочего — None."""
    s = out.get("settings", {})
    try:
        if out.get("protocol") in ("vless", "vmess"):
            v = s["vnext"][0]
        elif out.get("protocol") in ("trojan", "shadowsocks"):
            v = s["servers"][0]
        else:
            return None
        return v["address"], int(v["port"])
    except Exception:
        return None


def tcp_alive(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def prioritize(outs: list) -> list:
    """Порядок: живые vless -> другие живые -> без проверки (hysteria, UDP) -> не ответившие.
    Ничего не удаляется. Первый сервер определяет подпись и пинг записи в Happ,
    поэтому он должен быть рабочим, а не случайным."""
    eps = [endpoint(o) for o in outs]
    unique = sorted({e for e in eps if e})
    with ThreadPoolExecutor(max_workers=256) as ex:
        alive = dict(zip(unique, ex.map(lambda e: tcp_alive(*e), unique)))

    def rank(i):
        if key_of(outs[i]) in INSECURE:
            return 3
        if eps[i] is None:
            return 2
        if not alive[eps[i]] or key_of(outs[i]) in INSECURE:
            return 3
        return 0 if outs[i].get("protocol") == "vless" else 1

    order = sorted(range(len(outs)), key=rank)  # sorted стабилен: порядок источников внутри групп сохраняется
    ranks = [rank(i) for i in order]
    print(f"[ok] порядок серверов: живых vless {ranks.count(0)}, других живых {ranks.count(1)}, "
          f"без проверки (UDP) {ranks.count(2)}, не ответили {ranks.count(3)}")
    return [outs[i] for i in order]


MAX_PRUNE = 400  # сколько серверов максимум можно выбросить при проверке ядром
PRUNE_BUDGET = 45  # секунд на всю проверку ядром; дальше не ждём, остальные серверы оставляем


def xray_error(cfg: dict):
    """Проверяет конфиг настоящим ядром Xray (`xray run -test`). None — всё хорошо или проверка недоступна."""
    xray = os.environ.get("XRAY_BIN")
    if not xray:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False)
        path = f.name
    try:
        r = subprocess.run([xray, "run", "-test", "-c", path], capture_output=True, text=True, timeout=30)
    finally:
        os.unlink(path)
    return None if r.returncode == 0 else (r.stdout + r.stderr)


def prune_invalid(outs: list) -> list:
    """Один сервер, который ядро не принимает, ломает запуск всей записи.
    Поэтому такие серверы выбрасываем (в лог попадает причина); остальные остаются, порядок не меняется."""
    if not os.environ.get("XRAY_BIN"):
        print("[i] XRAY_BIN не задан: проверка ядром Xray пропущена")
        return outs
    outs, reasons = list(outs), []
    import time
    started = time.monotonic()
    for _ in range(MAX_PRUNE):
        if time.monotonic() - started > PRUNE_BUDGET:
            print(f"[i] проверка ядром заняла больше {PRUNE_BUDGET} с, остановилась; остальное не проверено")
            break
        err = xray_error(build_config("test", json.loads(json.dumps(outs)), PROBE))
        if err is None:
            break
        m = re.search(r"with tag " + re.escape(TAG) + r"(\d+)", err)
        if not m:
            print("[!] Ядро Xray ругается не на сервер, список не трогаю:\n" + err[-700:], file=sys.stderr)
            break
        outs.pop(int(m.group(1)))
        if len(reasons) < 5:
            reasons.append(err.strip().splitlines()[-1][:200])
    else:
        print("[!] достигнут лимит выброшенных серверов", file=sys.stderr)
    dropped = len(reasons) if len(reasons) < 5 else None
    print(f"[ok] проверка ядром Xray: осталось {len(outs)} серверов; примеры причин: {reasons or 'нет'}")
    return outs



LTE_WORDS = ("lte", "5g", "лте")
BYPASS_WORDS = ("глушил", "обход", "bypass", "jammer")


def is_lte_entry(name: str) -> bool:
    """Запись LTE: в названии записи есть LTE/5G/ЛТЕ."""
    n = name.lower()
    return any(w in n for w in LTE_WORDS)


def _srv_name(out: dict) -> str:
    return names_of.get(key_of(out), "").lower()


def pool_for(out_name: str, outs: list) -> list:
    """Серверы для записи. LTE-записи получают LTE-серверы и серверы обхода глушилок,
    остальные записи — обычные серверы (без LTE и без обхода)."""
    if is_lte_entry(out_name):
        return [o for o in outs if any(w in _srv_name(o) for w in LTE_WORDS + BYPASS_WORDS)]
    return [o for o in outs if not any(w in _srv_name(o) for w in LTE_WORDS + BYPASS_WORDS)]


def main():
    loaded, failed = {}, []

    def load_one(item):  # каждый источник — независимо
        name, url = item
        try:
            servers, skipped = load_servers(fetch(url))
            if not servers:
                raise ValueError("серверов не найдено")
            return name, servers, skipped, None
        except Exception as e:
            return name, None, None, e

    with ThreadPoolExecutor(max_workers=16) as ex:
        for name, servers, skipped, err in ex.map(load_one, SOURCES.items()):
            if err is not None:
                failed.append(name)
                print(f"[!] {name}: не загрузился ({err})", file=sys.stderr)
                continue
            loaded[name] = servers
            note = f", пропущено: {dict(skipped)}" if skipped else ""
            print(f"[ok] {name}: {len(servers)} серверов{note}")

    outs = collect(loaded)
    if failed:  # недоступный источник не должен приводить к потере серверов
        have = {key_of(o) for o in outs}
        prev_outs = previous_outbounds()
        for o in prev_outs:
            if strip_insecure(o):
                INSECURE.add(key_of(o))
        restored = [o for o in prev_outs if key_of(o) not in have]
        outs += restored
        print(f"[=] недоступны {failed}: из прошлой версии сохранено {len(restored)} серверов")
    if not outs:
        sys.exit("Серверов нет, файл не тронут")
    outs = prioritize(outs)
    outs = prune_invalid(outs)
    if not outs:
        sys.exit("После проверки серверов не осталось, файл не тронут")

    # лимиты: обычные записи — max_per_entry, LTE-записи — max_per_lte (0 — без лимита)
    lim_plain = int(_CFG.get("max_per_entry", 0) or 0)
    lim_lte = int(_CFG.get("max_per_lte", lim_plain) or 0)

    def take(name: str) -> list:
        pool = pool_for(name, outs)
        lim = lim_lte if is_lte_entry(name) else lim_plain
        return pool[:lim] if lim else pool

    names = [AUTO_NAME] + OLD_NAMES
    result, sizes = [], {}
    for n in names:
        chosen = take(AUTO_NAME if n == AUTO_NAME else n)
        if not chosen:
            print(f"[-] «{n}»: серверов под эту запись нет, пропуск")
            continue
        sizes[n] = len(chosen)
        result.append(build_config(n, json.loads(json.dumps(chosen)), PROBE))
    verify_groups(result, names)

    os.makedirs(os.path.dirname(OUT_FILE) or ".", exist_ok=True)
    with open(OUT_FILE, "w", encoding="utf-8") as f:
        f.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(f"[ok] {OUT_FILE}: записей {len(result)}; серверов по записям: {sizes}")


if __name__ == "__main__":
    main()
