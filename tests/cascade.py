#!/usr/bin/env python3
"""Cascade test: Xray client -> rrvpn entry -> exit -> destination, on loopback.
The exit is tried both as rrvpn and as the official Xray server.

usage: tests/cascade.py <rrvpn binary> <xray binary>
"""
import concurrent.futures, hashlib, http.server, json, os, socket, ssl, sys, urllib.parse

args = sys.argv[1:3]
sys.argv = [sys.argv[0], *args]
import e2e
from e2e import (DIGEST, PAYLOAD, RRVPN, WORK, XRAY, check, client_config, curl, serve_http, sh, socks_udp, spawn,
                 udp_echo, wait_port)

ENTRY, EXIT = 10443, 10444


def params(link):
    query = dict(urllib.parse.parse_qsl(link.split("?")[1].split("#")[0]))
    return query, link.split("//")[1].split("@")[0]


def rrvpn_server(name, port, *extra):
    cfg = f"{WORK}/{name}.toml"
    sh(RRVPN, "init", "--sni", "dest.test", "--dest", "127.0.0.1:18443", "--port", str(port),
       "--address", "127.0.0.1", "-c", cfg, *extra)
    text = open(cfg).read().replace("block_private = true", "block_private = false")
    open(cfg, "w").write(text)
    return cfg, sh(RRVPN, "links", "-c", cfg).split()


def xray_exit():
    """The same exit, played by Xray; returns the link the entry needs."""
    keys = sh(XRAY, "x25519").split("\n")
    values = [line.split(":", 1)[1].strip() for line in keys if ":" in line]
    private, public = values[0], values[1]
    uuid = sh(XRAY, "uuid").strip()
    json.dump({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": EXIT + 1, "protocol": "vless",
            "settings": {"clients": [{"id": uuid}], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp", "security": "reality",
                "xhttpSettings": {"path": "/x/", "mode": "stream-one"},
                "realitySettings": {"target": "127.0.0.1:18443", "serverNames": ["dest.test"],
                                    "privateKey": private, "shortIds": ["ab12"]},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow"}]}}],
    }, open(f"{WORK}/xray-exit.json", "w"))
    spawn(XRAY, "run", "-c", f"{WORK}/xray-exit.json", log="xray-exit.log")
    wait_port(EXIT + 1)
    return (f"vless://{uuid}@127.0.0.1:{EXIT + 1}?security=reality&sni=dest.test&pbk={public}&sid=ab12"
            "&type=xhttp&path=%2Fx%2F&mode=stream-one")


def download(name, url):
    r = curl(url)
    check(name, hashlib.sha256(r.stdout).hexdigest() == DIGEST, f"{len(r.stdout)} bytes {r.stderr.decode()}")


def upload(name, url):
    r = curl(url, "--data-binary", f"@{WORK}/upload", "-H", "Content-Type: application/octet-stream", "-H", "Expect:")
    check(name, r.stdout.decode() == DIGEST, r.stderr.decode() + r.stdout.decode()[:80])


def through(exit_name, link, socks_base):
    cfg, links = rrvpn_server(f"entry-{exit_name}", ENTRY, "--upstream", link)
    entry = spawn(RRVPN, "run", "-c", cfg, "-v", log=f"entry-{exit_name}.log")
    wait_port(ENTRY)
    test = e2e.subprocess.run([RRVPN, "test-upstream", "-c", cfg], capture_output=True, text=True, timeout=60)
    # The test fetches example.com from the exit; report it only when online.
    print(f"info: test-upstream: {(test.stdout + test.stderr).strip()}")

    xlink = next(x for x in links if "type=xhttp" in x)
    query, uuid = params(xlink)
    clients = []
    for n, (label, kw) in enumerate([("Vision", {}), ("XHTTP", {"xhttp_path": query["path"]})]):
        e2e.SOCKS = socks_base + n
        config = f"{WORK}/client-{exit_name}-{n}.json"
        json.dump(client_config(query["pbk"], uuid, query["sid"], port=e2e.SOCKS, **kw), open(config, "w"))
        clients.append(spawn(XRAY, "run", "-c", config, log=f"client-{exit_name}-{n}.log"))
        wait_port(e2e.SOCKS)
        tag = f"{label} via {exit_name} exit"
        for scheme, port, what in [("http", 18080, "plain HTTP"), ("https", 18444, "inner TLS 1.3"),
                                   ("https", 18445, "inner TLS 1.2")]:
            download(f"{tag}, download, {what}", f"{scheme}://127.0.0.1:{port}/")
            upload(f"{tag}, upload, {what}", f"{scheme}://127.0.0.1:{port}/")
        download(f"{tag}, domain name destination", "https://localhost:18444/")
        check(f"{tag}, UDP", socks_udp([b"ping", os.urandom(1200), os.urandom(4000)], "127.0.0.1", 17000))
        with concurrent.futures.ThreadPoolExecutor(48) as pool:
            got = list(pool.map(lambda _: hashlib.sha256(curl("https://127.0.0.1:18444/").stdout).hexdigest(),
                                range(96)))
        check(f"{tag}, 96 downloads, 48 in parallel", got == [DIGEST] * 96, f"{got.count(DIGEST)}/96")
    for p in [entry, *clients]:
        p.kill()
        p.wait()


def main():
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=dest.test",
       "-addext", "subjectAltName=DNS:dest.test", "-keyout", f"{WORK}/key.pem", "-out", f"{WORK}/cert.pem")
    spawn("openssl", "s_server", "-accept", "18443", "-cert", f"{WORK}/cert.pem", "-key", f"{WORK}/key.pem",
          "-tls1_3", "-alpn", "h2,http/1.1", "-www", "-quiet", log="dest.log")
    serve_http(http.server.ThreadingHTTPServer, "127.0.0.1", 18080)
    serve_http(http.server.ThreadingHTTPServer, "127.0.0.1", 18444, tls=ssl.TLSVersion.TLSv1_3)
    serve_http(http.server.ThreadingHTTPServer, "127.0.0.1", 18445, tls=ssl.TLSVersion.TLSv1_2)
    udp_echo(socket.AF_INET, "127.0.0.1", 17000)
    open(f"{WORK}/upload", "wb").write(PAYLOAD)
    wait_port(18443)

    cfg, links = rrvpn_server("exit", EXIT)
    exit_link = next(x for x in links if "type=xhttp" in x)
    exit_process = spawn(RRVPN, "run", "-c", cfg, "-v", log="exit.log")
    wait_port(EXIT)
    through("rrvpn", exit_link, 11300)
    through("Xray", xray_exit(), 11400)

    # The entry reconnects after the exit restarts, and fails closed when it is gone.
    exit_cfg = f"{WORK}/exit.toml"
    cfg, links = rrvpn_server("entry-restart", ENTRY, "--upstream", exit_link)
    spawn(RRVPN, "run", "-c", cfg, "-v", log="entry-restart.log")
    wait_port(ENTRY)
    query, uuid = params(next(x for x in links if "type=tcp" in x))
    e2e.SOCKS = 11500
    json.dump(client_config(query["pbk"], uuid, query["sid"], port=e2e.SOCKS), open(f"{WORK}/restart.json", "w"))
    spawn(XRAY, "run", "-c", f"{WORK}/restart.json", log="restart-client.log")
    wait_port(e2e.SOCKS)
    download("before the exit restarts", "http://127.0.0.1:18080/")
    exit_process.kill()
    exit_process.wait()
    exit_process = spawn(RRVPN, "run", "-c", exit_cfg, "-v", log="exit-again.log")
    wait_port(EXIT)
    download("after the exit restarts", "http://127.0.0.1:18080/")
    exit_process.kill()
    exit_process.wait()
    check("exit down: nothing leaks directly from the entry", curl("http://127.0.0.1:18080/").returncode != 0)


if __name__ == "__main__":
    try:
        main()
    finally:
        for p in e2e.procs:
            p.kill()
        print(f"logs: {WORK}")
    sys.exit(1 if e2e.failures else 0)
