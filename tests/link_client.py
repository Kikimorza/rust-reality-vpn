#!/usr/bin/env python3
"""Turns a vless:// link into an Xray client config with a SOCKS inbound.

usage: link_client.py LINK SOCKS_PORT > client.json
"""
import json, sys
from urllib.parse import parse_qs, urlsplit

link, port = urlsplit(sys.argv[1]), int(sys.argv[2])
q = {k: v[0] for k, v in parse_qs(link.query).items()}
stream = {
    "network": q["type"],
    "security": "reality",
    "realitySettings": {"serverName": q["sni"], "fingerprint": q["fp"], "publicKey": q["pbk"], "shortId": q["sid"]},
}
if q["type"] == "xhttp":
    stream["xhttpSettings"] = {"path": q["path"], "mode": q["mode"]}
json.dump({
    "log": {"loglevel": "warning"},
    "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": True}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"address": link.hostname, "port": link.port, "id": link.username,
                     "encryption": "none", "flow": q.get("flow", "")},
        "streamSettings": stream,
    }],
}, sys.stdout)
