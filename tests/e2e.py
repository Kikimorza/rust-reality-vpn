#!/usr/bin/env python3
"""End-to-end test: the official Xray client against this server, all on loopback.

usage: tests/e2e.py <rrvpn binary> <xray binary> [sing-box binary]
"""
import concurrent.futures, hashlib, http.server, json, os, socket, ssl, struct, subprocess, sys, tempfile
import threading, time, urllib.parse

RRVPN, XRAY = (os.path.abspath(p) for p in sys.argv[1:3])
SINGBOX = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else None
SOCKS = 11080
WORK = tempfile.mkdtemp(prefix="rrvpn-e2e-")
PAYLOAD = os.urandom(8 * 1024 * 1024)
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
procs, failures = [], []


class V6Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        body = hashlib.sha256(data).hexdigest().encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def sh(*a):
    return subprocess.run(a, check=True, capture_output=True, text=True).stdout


def spawn(*a, log):
    p = subprocess.Popen(a, stdout=open(f"{WORK}/{log}", "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def wait_port(port, host="127.0.0.1"):
    for _ in range(100):
        try:
            socket.create_connection((host, port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def serve_http(cls, host, port, tls=None):
    srv = cls((host, port), Handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{WORK}/cert.pem", f"{WORK}/key.pem")
        ctx.minimum_version = ctx.maximum_version = tls
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def udp_echo(family, host, port):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((host, port))

    def loop():
        while True:
            d, a = s.recvfrom(65535)
            s.sendto(d, a)

    threading.Thread(target=loop, daemon=True).start()


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok:
        failures.append(name)


def curl(url, *extra, proxy=True):
    args = ["curl", "-sS", "-k", "--max-time", "30", "--noproxy", "" if proxy else "*", *extra, url]
    if proxy:
        args[1:1] = ["-x", f"socks5h://127.0.0.1:{SOCKS}"]
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    return subprocess.run(args, capture_output=True, env=env)


def socks_udp(payload, host, port):
    c = socket.create_connection(("127.0.0.1", SOCKS), 5)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    reply = c.recv(64)
    relay = (socket.inet_ntoa(reply[4:8]), struct.unpack(">H", reply[8:10])[0])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    if ":" in host:
        addr = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    else:
        addr = b"\x01" + socket.inet_aton(host)
    try:
        for chunk in payload:
            u.sendto(b"\x00\x00\x00" + addr + struct.pack(">H", port) + chunk, relay)
            data = u.recv(65535)
            skip = 4 + (16 if data[3] == 4 else 4) + 2
            if data[skip:] != chunk:
                return False
        return True
    except OSError:
        return False
    finally:
        u.close()
        c.close()


def client_config(pbk, uuid, sid, flow="xtls-rprx-vision", server="127.0.0.1", sni="dest.test", port=11080,
                  fingerprint="firefox", xhttp_path=None):
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"address": server, "port": 10443, "id": uuid, "encryption": "none", "flow": flow},
            "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                "serverName": sni, "fingerprint": fingerprint, "publicKey": pbk, "shortId": sid}},
        }],
    }
    if xhttp_path:
        stream = config["outbounds"][0]["streamSettings"]
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {"path": xhttp_path, "mode": "stream-one"}
        config["outbounds"][0]["settings"]["flow"] = ""
    return config


def main():
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=dest.test",
       "-addext", "subjectAltName=DNS:dest.test", "-keyout", f"{WORK}/key.pem", "-out", f"{WORK}/cert.pem")
    # The site whose handshake is borrowed.
    spawn("openssl", "s_server", "-accept", "18443", "-cert", f"{WORK}/cert.pem", "-key", f"{WORK}/key.pem",
          "-tls1_3", "-alpn", "h2,http/1.1", "-www", "-quiet", log="dest.log")
    serve_http(http.server.ThreadingHTTPServer, "127.0.0.1", 18080)
    serve_http(http.server.ThreadingHTTPServer, "127.0.0.1", 18444, tls=ssl.TLSVersion.TLSv1_3)
    serve_http(http.server.ThreadingHTTPServer, "127.0.0.1", 18445, tls=ssl.TLSVersion.TLSv1_2)
    have_v6 = True
    try:
        serve_http(V6Server, "::1", 18446, tls=ssl.TLSVersion.TLSv1_3)
        udp_echo(socket.AF_INET6, "::1", 17001)
    except OSError:
        have_v6 = False
    udp_echo(socket.AF_INET, "127.0.0.1", 17000)

    cfg = f"{WORK}/server.toml"
    sh(RRVPN, "init", "--sni", "dest.test", "--dest", "127.0.0.1:18443", "--port", "10443",
       "--address", "127.0.0.1", "-c", cfg)
    text = open(cfg).read().replace("block_private = true", "block_private = false")
    open(cfg, "w").write(text)
    links = sh(RRVPN, "links", "-c", cfg).split()
    link = next(x for x in links if "type=tcp" in x)
    xlink = next(x for x in links if "type=xhttp" in x)
    xquery = dict(kv.split("=") for kv in xlink.split("?")[1].split("#")[0].split("&"))
    xpath = urllib.parse.unquote(xquery["path"])
    uuid = link.split("//")[1].split("@")[0]
    query = dict(kv.split("=") for kv in link.split("?")[1].split("#")[0].split("&"))
    spawn(RRVPN, "run", "-c", cfg, "-v", log="server.log")
    wait_port(18443)
    wait_port(10443)

    json.dump(client_config(query["pbk"], uuid, query["sid"]), open(f"{WORK}/client.json", "w"))
    spawn(XRAY, "run", "-c", f"{WORK}/client.json", log="client.log")
    wait_port(11080)

    def download(name, url):
        r = curl(url)
        got = hashlib.sha256(r.stdout).hexdigest()
        check(name, got == DIGEST, f"{len(r.stdout)} bytes {r.stderr.decode()}")

    open(f"{WORK}/upload", "wb").write(PAYLOAD)

    def upload(name, url):
        r = curl(url, "--data-binary", f"@{WORK}/upload", "-H", "Content-Type: application/octet-stream",
                 "-H", "Expect:")
        check(name, r.stdout.decode() == DIGEST, r.stderr.decode() + r.stdout.decode()[:80])

    for scheme, port, label in [("http", 18080, "plain HTTP"), ("https", 18444, "inner TLS 1.3 (direct copy)"),
                                ("https", 18445, "inner TLS 1.2")]:
        download(f"download, {label}", f"{scheme}://127.0.0.1:{port}/")
        upload(f"upload, {label}", f"{scheme}://127.0.0.1:{port}/")
    download("domain name destination", "https://localhost:18444/")
    if have_v6:
        download("IPv6 destination", "https://[::1]:18446/")
    for i in range(20):
        if hashlib.sha256(curl("https://127.0.0.1:18444/").stdout).hexdigest() != DIGEST:
            check("20 sequential connections", False, f"at {i}")
            break
    else:
        check("20 sequential connections", True)

    check("UDP over IPv4 (XUDP)", socks_udp([b"ping", os.urandom(1200), b"x" * 4000], "127.0.0.1", 17000))
    if have_v6:
        check("UDP over IPv6 (XUDP)", socks_udp([b"ping6", os.urandom(1200)], "::1", 17001))

    if SINGBOX:
        global SOCKS
        SOCKS = 11090
        json.dump({
            "log": {"level": "warn"},
            "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": SOCKS}],
            "outbounds": [{
                "type": "vless", "server": "127.0.0.1", "server_port": 10443, "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "dest.test",
                        "utls": {"enabled": True, "fingerprint": "chrome"},
                        "reality": {"enabled": True, "public_key": query["pbk"], "short_id": query["sid"]}},
            }],
        }, open(f"{WORK}/singbox.json", "w"))
        spawn(SINGBOX, "run", "-c", f"{WORK}/singbox.json", log="singbox.log")
        wait_port(SOCKS)
        for scheme, port, label in [("http", 18080, "plain HTTP"), ("https", 18444, "inner TLS 1.3"),
                                    ("https", 18445, "inner TLS 1.2")]:
            download(f"sing-box download, {label}", f"{scheme}://127.0.0.1:{port}/")
            upload(f"sing-box upload, {label}", f"{scheme}://127.0.0.1:{port}/")
        check("sing-box UDP (XUDP)", socks_udp([b"ping", os.urandom(1200)], "127.0.0.1", 17000))
        SOCKS = 11080

    # XHTTP on the same port, plus other browser fingerprints for both transports.
    all_targets = [("http", 18080, "plain HTTP"), ("https", 18444, "inner TLS 1.3")]
    for n, (label, kw) in enumerate([
        ("XHTTP", {"xhttp_path": xpath}),
        ("XHTTP chrome", {"xhttp_path": xpath, "fingerprint": "chrome"}),
        ("Vision chrome", {"fingerprint": "chrome"}),
    ]):
        SOCKS = 11200 + n
        json.dump(client_config(query["pbk"], uuid, query["sid"], port=SOCKS, **kw), open(f"{WORK}/x{n}.json", "w"))
        spawn(XRAY, "run", "-c", f"{WORK}/x{n}.json", log=f"x{n}.log")
        wait_port(SOCKS)
        for scheme, port, what in all_targets:
            download(f"{label} download, {what}", f"{scheme}://127.0.0.1:{port}/")
            upload(f"{label} upload, {what}", f"{scheme}://127.0.0.1:{port}/")
        check(f"{label} UDP", socks_udp([b"ping", os.urandom(1200), os.urandom(4000)], "127.0.0.1", 17000))
        with concurrent.futures.ThreadPoolExecutor(32) as pool:
            got = list(pool.map(lambda _: hashlib.sha256(curl("https://127.0.0.1:18444/").stdout).hexdigest(), range(64)))
        check(f"{label} 64 downloads, 32 in parallel", got == [DIGEST] * 64, f"{got.count(DIGEST)}/64")
    SOCKS = 11080

    # Probing: without the keys the server must look exactly like the destination.
    def seen_cert(port):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            with ctx.wrap_socket(s, server_hostname="dest.test") as t:
                return t.getpeercert(binary_form=True), t.version(), t.cipher()[0]

    check("prober sees the destination certificate", seen_cert(10443) == seen_cert(18443))
    r = curl("https://127.0.0.1:10443/", "--http1.1", proxy=False)
    check("prober gets the destination page", b"s_server" in r.stdout or b"Ciphers" in r.stdout, r.stderr.decode())

    def raw_reply(port):
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            s.settimeout(5)
            out = b""
            try:
                while d := s.recv(4096):
                    out += d
            except OSError:
                out += b"<reset>"
            return out

    check("non-TLS probe answered like the destination", raw_reply(10443) == raw_reply(18443))

    def closes_after(port, hello):
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.sendall(hello)
            s.settimeout(36)
            start = time.monotonic()
            try:
                s.recv(1)
                return time.monotonic() - start
            except socket.timeout:
                return None

    check("stalled ClientHello is left to the destination", closes_after(10443, b"\x16\x03\x01") is None)

    # Wrong credentials must not get through.
    for n, (name, kw) in enumerate([
        ("wrong short id refused", {"sid": "0011223344556677"}),
        ("wrong public key refused", {"pbk": "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTI"}),
        ("unknown user refused", {"uuid": "11111111-2222-4333-8444-555555555555"}),
        ("TCP without Vision refused", {"flow": ""}),
    ]):
        args = {"pbk": query["pbk"], "uuid": uuid, "sid": query["sid"], **kw}
        args["port"] = 11100 + n
        json.dump(client_config(**args), open(f"{WORK}/bad{n}.json", "w"))
        p = spawn(XRAY, "run", "-c", f"{WORK}/bad{n}.json", log=f"bad{n}.log")
        wait_port(args["port"])
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        r = subprocess.run(["curl", "-sS", "--max-time", "8", "--noproxy", "", "-x",
                            f"socks5h://127.0.0.1:{args['port']}", "http://127.0.0.1:18080/", "-o", os.devnull],
                           capture_output=True, env=env)
        check(name, r.returncode != 0)
        p.kill()


if __name__ == "__main__":
    try:
        main()
    finally:
        for p in procs:
            p.kill()
        print(f"logs: {WORK}")
    sys.exit(1 if failures else 0)
