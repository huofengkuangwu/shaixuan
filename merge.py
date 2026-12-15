import base64, json, re, socket, ssl, time, urllib.parse, requests, yaml
from concurrent.futures import ThreadPoolExecutor

B = "https://gitlab.com"
M = "https://gitlabip.xyz"

# 目标保留地区及优先级权重（数字越小排越靠前）
TARGET_COUNTRIES = {
    "HK": ("🇭🇰香港", 1),
    "TW": ("🇹🇼台湾", 2),
    "JP": ("🇯🇵日本", 3),
    "KR": ("🇰🇷韩国", 4),
    "SG": ("🇸🇬新加坡", 5),
    "US": ("🇺🇸美国", 6),
}

# 最大允许握手延迟（毫秒），超过此值的慢节点直接剔除
MAX_LATENCY_MS = 1800
# 最终保留的优质节点上限
MAX_NODES = 80

URLS = [
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/1/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/2/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/3/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/4/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/1/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/2/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/3/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/4/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/5/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/6/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/4/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/4/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/juicity/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/juicity/2/config.json",
    "https://www.gitlabip.xyz/Alvin9999/PAC/master/backup/img/1/2/ipp/mieru/1/config.json",
    "https://www.gitlabip.xyz/Alvin9999/PAC/master/backup/img/1/2/ipp/mieru/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/naiveproxy/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/naiveproxy/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/shadowquic/1/client.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/shadowquic/2/client.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/singbox/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/singbox/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/4/config.json",
    "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/singbox.json",
    "https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top.txt",
    "https://raw.githubusercontent.com/LeilaoMi/AutoMergePublicNodes-Optimized/main/output/verified.json",
]

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
BAD_SNI = ("t.me", "http://", "https://", "http%", "socks5://", "127.0.0.1", "<nil>", "\\u", "#")
seen, candidates = set(), []

def num(v, d=""):
    m = re.search(r"\d+", str(v))
    return m.group(0) if m else d

def h_fmt(s):
    c = str(s).strip().strip("[]")
    return f"[{c}]" if ":" in c else c

def ok_sni(sni):
    s = str(sni or "").strip()
    low = s.lower()
    return bool(s) and len(s) <= 80 and low not in ("off", "none", "null", "https", "http") and not any(k in low for k in BAD_SNI)

def add(proto, srv, port, sni, uri):
    s, p = str(srv or "").strip().strip("[]"), num(port)
    if not s or not p or len(s) > 100 or any(k in s.lower() for k in ("t.me", "http", "127.0.0.1")):
        return
    key = (proto.lower(), s.lower(), p)
    if key not in seen:
        seen.add(key)
        candidates.append((proto.lower(), s, int(p), str(sni or s), uri))

def parse_yaml(d):
    for p in d.get("proxies", []):
        if not isinstance(p, dict): continue
        t, s, pt = str(p.get("type", "")).lower(), p.get("server"), p.get("port")
        hf, pn, ins = h_fmt(s), num(pt), (1 if p.get("skip-cert-verify") else 0)
        sni = p.get("servername") or p.get("sni", "")
        rm = urllib.parse.quote(f"{t.upper()}_{len(candidates)+1}_{str(s).strip()}")
        if t == "hysteria":
            au = urllib.parse.quote(str(p.get("auth-str") or p.get("auth_str", "")))
            add(t, s, pt, sni, f"hysteria://{hf}:{pn}?auth={au}&peer={sni}&insecure={ins}&upmbps={num(p.get('up'),'11')}&downmbps={num(p.get('down'),'55')}&alpn=h3#{rm}")
        elif t == "hysteria2":
            add(t, s, pt, sni, f"hysteria2://{urllib.parse.quote(str(p.get('password','')))}@{hf}:{pn}?sni={sni}&insecure={ins}#{rm}")
        elif t == "vless":
            tls = "tls" if p.get("tls") else "none"
            add(t, s, pt, sni, f"vless://{p.get('uuid','')}@{hf}:{pn}?encryption=none&security={tls}&sni={sni}&type={p.get('network','tcp')}&allowInsecure={ins}#{rm}")

def parse_sb(d, strict=False):
    for ob in d.get("outbounds", []):
        if not isinstance(ob, dict): continue
        t = str(ob.get("type", "")).lower()
        if t not in ("hysteria2", "vless", "tuic"): continue
        s, pt = ob.get("server"), ob.get("server_port")
        tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
        sni, ins = str(tls.get("server_name", "")).strip(), (1 if tls.get("insecure") else 0)
        if strict and sni and not ok_sni(sni): continue
        hf, pn = h_fmt(s), num(pt)
        rm = urllib.parse.quote(f"{t.upper()}_{len(candidates)+1}_{str(s).strip()}")
        if t == "hysteria2" and str(ob.get("password", "")).strip():
            add(t, s, pt, sni, f"hysteria2://{urllib.parse.quote(str(ob['password']).strip())}@{hf}:{pn}?sni={sni}&insecure={ins}#{rm}")
        elif t == "vless":
            uid = str(ob.get("uuid", "")).strip()
            rl = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
            pbk, sid = str(rl.get("public_key", "")).strip(), str(rl.get("short_id", "")).strip()
            if strict and (not UUID_RE.match(uid) or not pbk): continue
            sec = "reality" if pbk else ("tls" if tls.get("enabled") else "none")
            tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
            net = str(tr.get("type", "tcp")).lower()
            path, host, svc = urllib.parse.quote(str(tr.get("path", ""))), urllib.parse.quote(str((tr.get("headers") or {}).get("Host", ""))), urllib.parse.quote(str(tr.get("service_name", "")))
            ext = f"&serviceName={svc}" if net == "grpc" and svc else f"&host={host}&path={path}"
            add(t, s, pt, sni, f"vless://{uid}@{hf}:{pn}?encryption=none&flow={ob.get('flow','')}&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&type={net}{ext}&fp=chrome&allowInsecure={ins}#{rm}")
        elif t == "tuic":
            uid, pw_raw = str(ob.get("uuid", "")).strip(), str(ob.get("password", "")).strip()
            if strict and not UUID_RE.match(uid): continue
            add(t, s, pt, sni, f"tuic://{uid}:{urllib.parse.quote(pw_raw)}@{hf}:{pn}?sni={sni}&congestion_control=bbr&alpn=h3&allow_insecure={ins}#{rm}")

def parse_json(u, d):
    if not isinstance(d, dict): return
    if "/hysteria/" in u and ":" in str(d.get("server", "")):
        s, pt = str(d["server"]).rsplit(":", 1)
        ins, au, sni = (1 if d.get("insecure") else 0), urllib.parse.quote(str(d.get("auth_str", ""))), d.get("server_name", "")
        add("hysteria", s, pt, sni, f"hysteria://{h_fmt(s)}:{num(pt)}?auth={au}&peer={sni}&insecure={ins}&upmbps={num(d.get('up_mbps'),'11')}&downmbps={num(d.get('down_mbps'),'55')}&alpn=h3#{urllib.parse.quote(f'HYSTERIA_{len(candidates)+1}_{s}')}")
    elif "/hysteria2/" in u and ":" in str(d.get("server", "")):
        s, pt = str(d["server"]).rsplit(":", 1)
        tls = d.get("tls") if isinstance(d.get("tls"), dict) else {}
        sni, ins = tls.get("sni") or tls.get("server_name", ""), (1 if tls.get("insecure") else 0)
        add("hysteria2", s, pt, sni, f"hysteria2://{urllib.parse.quote(str(d.get('auth','')))}@{h_fmt(s)}:{num(pt)}?sni={sni}&insecure={ins}#{urllib.parse.quote(f'HYSTERIA2_{len(candidates)+1}_{s}')}")
    elif "/naiveproxy/" in u and "proxy" in d:
        pu = str(d["proxy"])
        pr = urllib.parse.urlparse(pu)
        if pr.hostname and pr.port: add("naive", pr.hostname, pr.port, pr.hostname, f"naive+{pu}#{urllib.parse.quote(f'NAIVE_{len(candidates)+1}_{pr.hostname}')}")
    elif "/juicity/" in u and ":" in str(d.get("server", "")):
        s, pt = str(d["server"]).rsplit(":", 1)
        ins, sni = (1 if d.get("allow_insecure") else 0), d.get("sni", "")
        add("juicity", s, pt, sni, f"juicity://{d.get('uuid','')}:{urllib.parse.quote(str(d.get('password','')))}@{h_fmt(s)}:{num(pt)}?sni={sni}&allow_insecure={ins}#{urllib.parse.quote(f'JUICITY_{len(candidates)+1}_{s}')}")
    elif "/singbox/" in u: parse_sb(d, False)
    elif "Au1rxx/free-vpn-subscriptions" in u: parse_sb(d, True)
    elif "/xray/" in u:
        for ob in d.get("outbounds", []):
            if not isinstance(ob, dict): continue
            pr, st = str(ob.get("protocol", "")).lower(), (ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {})
            for vn in (ob.get("settings") or {}).get("vnext", []):
                s, pt = vn.get("address"), vn.get("port")
                for usr in vn.get("users", []):
                    rm = urllib.parse.quote(f"{pr.upper()}_{len(candidates)+1}_{s}")
                    if pr == "vless":
                        rl, ts = st.get("realitySettings") or {}, st.get("tlsSettings") or {}
                        tr = st.get("xhttpSettings") or st.get("splithttpSettings") or st.get("wsSettings") or {}
                        ins, sni = (1 if ts.get("allowInsecure") else 0), (rl.get("serverName") or ts.get("serverName", ""))
                        path, host = urllib.parse.quote(str(tr.get("path", ""))), urllib.parse.quote(str(tr.get("host") or (tr.get("headers") or {}).get("Host", "")))
                        mp = f"&mode={tr['mode']}" if tr.get("mode") else ""
                        add("vless", s, pt, sni, f"vless://{usr.get('id','')}@{h_fmt(s)}:{num(pt)}?encryption=none&flow={usr.get('flow','')}&security={st.get('security','none')}&sni={sni}&pbk={rl.get('publicKey','')}&sid={rl.get('shortId','')}&type={st.get('network','tcp')}&host={host}&path={path}{mp}&fp=chrome&allowInsecure={ins}#{rm}")

def check_alive_and_latency(item):
    """全量强制测活并记录真实握手延迟(ms)"""
    proto, host, port, sni, uri = item
    try:
        sock_t = socket.SOCK_STREAM if proto in ("vless", "trojan", "naive") else socket.SOCK_DGRAM
        infos = socket.getaddrinfo(host, port, type=sock_t)
        if not infos:
            return None
        af, socktype, _, _, sa = infos[0]
        resolved_ip = sa[0]

        t0 = time.perf_counter()
        if proto in ("vless", "trojan", "naive"):
            with socket.socket(af, socket.SOCK_STREAM) as sock:
                sock.settimeout(2.0)
                sock.connect(sa)
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=sni or host):
                    latency_ms = int((time.perf_counter() - t0) * 1000)
        else:
            with socket.socket(af, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1.8)
                sock.sendto(b"\xc0\x00\x00\x00\x01\x08\x00\x00" + b"\x00" * 1200, sa)
                data, _ = sock.recvfrom(1500)
                if not data:
                    return None
                latency_ms = int((time.perf_counter() - t0) * 1000)

        if latency_ms <= MAX_LATENCY_MS:
            return (uri, resolved_ip, latency_ms)
    except Exception:
        return None
    return None

def filter_and_sort(alive_items):
    unique_ips = list({ip for _, ip, _ in alive_items})
    ip_country = {}

    for i in range(0, len(unique_ips), 100):
        batch = unique_ips[i:i+100]
        try:
            r = requests.post("http://ip-api.com/batch", json=batch, timeout=15)
            if r.status_code == 200:
                for entry in r.json():
                    if entry.get("status") == "success":
                        ip_country[entry["query"]] = entry.get("countryCode", "")
        except Exception as e:
            print(f"地区批量查询异常: {e}")

    matched = []
    for uri, ip, lat in alive_items:
        code = ip_country.get(ip)
        if code in TARGET_COUNTRIES:
            tag, priority = TARGET_COUNTRIES[code]
            matched.append((priority, lat, tag, uri))

    # 排序规则：先按地区优先级（港>台>日>韩>新>美），同地区内按握手延迟从低到高排序
    matched.sort(key=lambda x: (x[0], x[1]))

    final_uris = []
    for _, lat, tag, uri in matched[:MAX_NODES]:
        base_uri, sep, remark = uri.partition("#")
        prefix = urllib.parse.quote(f"{tag}_{lat}ms_")
        new_remark = prefix + remark if sep else urllib.parse.quote(f"{tag}_{lat}ms")
        final_uris.append(f"{base_uri}#{new_remark}")
    return final_uris

def fetch_one(t):
    try:
        r = requests.get(t, headers={"User-Agent": "Mozilla/5.0"}, timeout=20)
        if r.status_code == 200 and not r.text.lstrip().startswith("<"):
            return r.text.strip()
    except Exception:
        return None
    return None

for u in URLS:
    for t in ([u.replace(B, M), u] if B in u else [u]):
        txt = fetch_one(t)
        if txt:
            if u.endswith(".json"):
                parse_json(u, json.loads(txt))
            elif u.endswith(".yaml"):
                parse_yaml(yaml.safe_load(txt) or {})
            break

print(f"初步去重候选节点: {len(candidates)} 个，正在全量测活与测速...")
with ThreadPoolExecutor(max_workers=40) as pool:
    alive_items = [res for res in pool.map(check_alive_and_latency, candidates) if res]

print(f"低延迟测活通过 {len(alive_items)} 个，正在按地区筛选并择优排序...")
final_uris = filter_and_sort(alive_items)

raw = "\n".join(final_uris)
open("sub.txt", "w", encoding="utf-8").write(base64.b64encode(raw.encode()).decode())
open("nodes_plain.txt", "w", encoding="utf-8").write(raw)
print(f"筛选完成！最终保留最优的 {len(final_uris)} 个高速节点。")
