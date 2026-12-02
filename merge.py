import base64, json, re, urllib.parse, requests, yaml

B = "https://gitlab.com"
M = "https://gitlabip.xyz"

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

]

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
BAD_SNI = ("t.me", "http://", "https://", "http%", "socks5://", "127.0.0.1", "<nil>", "\\u", "#")
seen, uris = set(), []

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

def add(proto, srv, port, uri):
    s, p = str(srv or "").strip().strip("[]"), num(port)
    if not s or not p or len(s) > 100 or any(k in s.lower() for k in ("t.me", "http", "127.0.0.1")):
        return
    key = (proto.lower(), s.lower(), p)
    if key not in seen:
        seen.add(key)
        uris.append(uri)

def parse_yaml(d):
    for p in d.get("proxies", []):
        if not isinstance(p, dict): continue
        t, s, pt = str(p.get("type", "")).lower(), p.get("server"), p.get("port")
        hf, pn, ins = h_fmt(s), num(pt), (1 if p.get("skip-cert-verify") else 0)
        rm = urllib.parse.quote(f"{t.upper()}_{len(uris)+1}_{str(s).strip()}")
        if t == "hysteria":
            au = urllib.parse.quote(str(p.get("auth-str") or p.get("auth_str", "")))
            add(t, s, pt, f"hysteria://{hf}:{pn}?auth={au}&peer={p.get('sni','')}&insecure={ins}&upmbps={num(p.get('up'),'11')}&downmbps={num(p.get('down'),'55')}&alpn=h3#{rm}")
        elif t == "hysteria2":
            add(t, s, pt, f"hysteria2://{urllib.parse.quote(str(p.get('password','')))}@{hf}:{pn}?sni={p.get('sni','')}&insecure={ins}#{rm}")
        elif t == "vless":
            sni, tls = (p.get("servername") or p.get("sni", "")), ("tls" if p.get("tls") else "none")
            add(t, s, pt, f"vless://{p.get('uuid','')}@{hf}:{pn}?encryption=none&security={tls}&sni={sni}&type={p.get('network','tcp')}&allowInsecure={ins}#{rm}")
        elif t == "trojan":
            add(t, s, pt, f"trojan://{urllib.parse.quote(str(p.get('password','')))}@{hf}:{pn}?sni={p.get('sni','')}&allowInsecure={ins}#{rm}")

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
        rm = urllib.parse.quote(f"{t.upper()}_{len(uris)+1}_{str(s).strip()}")
        if t == "hysteria2" and str(ob.get("password", "")).strip():
            add(t, s, pt, f"hysteria2://{urllib.parse.quote(str(ob['password']).strip())}@{hf}:{pn}?sni={sni}&insecure={ins}#{rm}")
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
            add(t, s, pt, f"vless://{uid}@{hf}:{pn}?encryption=none&flow={ob.get('flow','')}&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&type={net}{ext}&fp=chrome&allowInsecure={ins}#{rm}")
        elif t == "tuic":
            uid, pw_raw = str(ob.get("uuid", "")).strip(), str(ob.get("password", "")).strip()
            if strict and not UUID_RE.match(uid): continue
            add(t, s, pt, f"tuic://{uid}:{urllib.parse.quote(pw_raw)}@{hf}:{pn}?sni={sni}&congestion_control=bbr&alpn=h3&allow_insecure={ins}#{rm}")

def parse_json(u, d):
    if not isinstance(d, dict): return
    if "/hysteria/" in u and ":" in str(d.get("server", "")):
        s, pt = str(d["server"]).rsplit(":", 1)
        ins, au = (1 if d.get("insecure") else 0), urllib.parse.quote(str(d.get("auth_str", "")))
        add("hysteria", s, pt, f"hysteria://{h_fmt(s)}:{num(pt)}?auth={au}&peer={d.get('server_name','')}&insecure={ins}&upmbps={num(d.get('up_mbps'),'11')}&downmbps={num(d.get('down_mbps'),'55')}&alpn=h3#{urllib.parse.quote(f'HYSTERIA_{len(uris)+1}_{s}')}")
    elif "/hysteria2/" in u and ":" in str(d.get("server", "")):
        s, pt = str(d["server"]).rsplit(":", 1)
        tls = d.get("tls") if isinstance(d.get("tls"), dict) else {}
        sni, ins = tls.get("sni") or tls.get("server_name", ""), (1 if tls.get("insecure") else 0)
        add("hysteria2", s, pt, f"hysteria2://{urllib.parse.quote(str(d.get('auth','')))}@{h_fmt(s)}:{num(pt)}?sni={sni}&insecure={ins}#{urllib.parse.quote(f'HYSTERIA2_{len(uris)+1}_{s}')}")
    elif "/naiveproxy/" in u and "proxy" in d:
        pu = str(d["proxy"])
        pr = urllib.parse.urlparse(pu)
        if pr.hostname and pr.port: add("naive", pr.hostname, pr.port, f"naive+{pu}#{urllib.parse.quote(f'NAIVE_{len(uris)+1}_{pr.hostname}')}")
    elif "/juicity/" in u and ":" in str(d.get("server", "")):
        s, pt = str(d["server"]).rsplit(":", 1)
        ins = 1 if d.get("allow_insecure") else 0
        add("juicity", s, pt, f"juicity://{d.get('uuid','')}:{urllib.parse.quote(str(d.get('password','')))}@{h_fmt(s)}:{num(pt)}?sni={d.get('sni','')}&allow_insecure={ins}#{urllib.parse.quote(f'JUICITY_{len(uris)+1}_{s}')}")
    elif "/singbox/" in u: parse_sb(d, False)
    elif "Au1rxx/free-vpn-subscriptions" in u: parse_sb(d, True)
    elif "/xray/" in u:
        for ob in d.get("outbounds", []):
            if not isinstance(ob, dict): continue
            pr, st = str(ob.get("protocol", "")).lower(), (ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {})
            for vn in (ob.get("settings") or {}).get("vnext", []):
                s, pt = vn.get("address"), vn.get("port")
                for usr in vn.get("users", []):
                    rm = urllib.parse.quote(f"{pr.upper()}_{len(uris)+1}_{s}")
                    if pr == "vless":
                        rl, ts = st.get("realitySettings") or {}, st.get("tlsSettings") or {}
                        tr = st.get("xhttpSettings") or st.get("splithttpSettings") or st.get("wsSettings") or {}
                        ins, sni = (1 if ts.get("allowInsecure") else 0), (rl.get("serverName") or ts.get("serverName", ""))
                        path, host = urllib.parse.quote(str(tr.get("path", ""))), urllib.parse.quote(str(tr.get("host") or (tr.get("headers") or {}).get("Host", "")))
                        mp = f"&mode={tr['mode']}" if tr.get("mode") else ""
                        add("vless", s, pt, f"vless://{usr.get('id','')}@{h_fmt(s)}:{num(pt)}?encryption=none&flow={usr.get('flow','')}&security={st.get('security','none')}&sni={sni}&pbk={rl.get('publicKey','')}&sid={rl.get('shortId','')}&type={st.get('network','tcp')}&host={host}&path={path}{mp}&fp=chrome&allowInsecure={ins}#{rm}")
                    elif pr == "vmess":
                        ws = st.get("wsSettings") or {}
                        obj = {"v": "2", "ps": f"VMESS_{len(uris)+1}_{s}", "add": str(s).strip(), "port": num(pt), "id": usr.get("id", ""), "aid": "0", "net": st.get("network", "tcp"), "type": "none", "host": (ws.get("headers") or {}).get("Host", ""), "path": ws.get("path", ""), "tls": "tls" if st.get("security") == "tls" else ""}
                        add("vmess", s, pt, "vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode())

for u in URLS:
    for t in ([u.replace(B, M), u] if B in u else [u]):
        try:
            r = requests.get(t, headers={"User-Agent": "Mozilla/5.0"}, timeout=20)
            if r.status_code == 200 and not r.text.lstrip().startswith("<"):
                txt = r.text.strip()
                if u.endswith(".json"): parse_json(u, json.loads(txt))
                elif u.endswith(".yaml"): parse_yaml(yaml.safe_load(txt) or {})
                break
        except Exception: pass

raw = "\n".join(uris)
open("sub.txt", "w", encoding="utf-8").write(base64.b64encode(raw.encode()).decode())
open("nodes_plain.txt", "w", encoding="utf-8").write(raw)
print(f"完成！共合并并去重保留 {len(uris)} 个独立节点。")
