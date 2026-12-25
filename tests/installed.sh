#!/usr/bin/env bash
# Run after install.sh on the same machine: every printed link must carry real
# internet traffic. usage: sudo tests/installed.sh <xray binary>
set -euo pipefail
xray=$1
here=$(dirname "$(readlink -f "$0")")
work=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work"' EXIT

port=12000
mapfile -t links < <(rrvpn links | grep '^vless://')
[[ ${#links[@]} -gt 0 ]]
for link in "${links[@]}"; do
  port=$((port + 1))
  python3 -I "$here/link_client.py" "$link" "$port" >"$work/$port.json"
  "$xray" run -c "$work/$port.json" >"$work/$port.log" 2>&1 &
  pids+=($!)
  sleep 1
  if curl -fsS --retry 2 --max-time 20 -x "socks5h://127.0.0.1:$port" https://example.com -o /dev/null; then
    echo "PASS ${link##*#}"
  else
    echo "FAIL ${link##*#}"
    cat "$work/$port.log"
    journalctl -u rrvpn -n 30 --no-pager
    exit 1
  fi
done
