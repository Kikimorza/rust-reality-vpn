#!/usr/bin/env bash
# rrvpn installer for Ubuntu / Debian.
#
#   curl -fsSL https://raw.githubusercontent.com/Kikimorza/rust-reality-vpn/main/install.sh | sudo bash
#
# Options (after `sudo bash -s --`):
#   --port N          listening port (default 443)
#   --sni DOMAIN      site to imitate (default: the fastest suitable one)
#   --address IP      public address for client links (repeatable, default: detected)
#   --upstream 'LINK' cascade: forward everything to another rrvpn server, given
#                     by its ...-xhttp-... link (keep the quotes)
#   --direct          leave the cascade, connect to the internet directly again
#   --uninstall       remove the server
# Running it again upgrades the binary and keeps keys and users.
set -euo pipefail

REPO="${RRVPN_REPO:-Kikimorza/rust-reality-vpn}"
BIN=/usr/local/bin/rrvpn
DIR=/etc/rrvpn
CONF=$DIR/config.toml
UNIT=/etc/systemd/system/rrvpn.service
SYSCTL=/etc/sysctl.d/99-rrvpn.conf
CANDIDATES="www.microsoft.com www.nvidia.com www.amd.com www.samsung.com www.asus.com www.logitech.com addons.mozilla.org dl.google.com"

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }

uninstall() {
  systemctl disable --now rrvpn 2>/dev/null || true
  rm -f "$UNIT" "$BIN" "$SYSCTL"
  rm -rf "$DIR"
  userdel rrvpn 2>/dev/null || true
  systemctl daemon-reload
  say "rrvpn удалён (правила firewall не менялись)"
}

build_from_source() {
  say "Готового бинарника нет, собираю из исходников (несколько минут)"
  apt-get update -qq
  apt-get install -y -qq build-essential git curl ca-certificates >/dev/null
  export RUSTUP_HOME="$TMP/rustup" CARGO_HOME="$TMP/cargo"
  curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o "$TMP/rustup.sh"
  sh "$TMP/rustup.sh" -y --profile minimal --no-modify-path >/dev/null
  git clone -q --depth 1 "https://github.com/$REPO" "$TMP/src"
  # LTO needs a lot of memory; small VPS plans do without it.
  (cd "$TMP/src" && CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 \
    "$CARGO_HOME/bin/cargo" build --release --locked)
  cp "$TMP/src/target/release/rrvpn" "$TMP/rrvpn"
}

fetch_binary() {
  local arch name base
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) arch="" ;;
  esac
  if [[ -n "${RRVPN_BINARY:-}" ]]; then
    cp "$RRVPN_BINARY" "$TMP/rrvpn"
  elif [[ -n $arch ]]; then
    name="rrvpn-linux-$arch"
    base="https://github.com/$REPO/releases/latest/download"
    if curl --proto '=https' -fsSL "$base/$name" -o "$TMP/$name" &&
      curl --proto '=https' -fsSL "$base/SHA256SUMS" -o "$TMP/SHA256SUMS"; then
      (cd "$TMP" && grep " $name\$" SHA256SUMS | sha256sum -c --quiet -) || die "контрольная сумма не совпала"
      mv "$TMP/$name" "$TMP/rrvpn"
    else
      build_from_source
    fi
  else
    build_from_source
  fi
  chmod 755 "$TMP/rrvpn"
  "$TMP/rrvpn" version >/dev/null || die "бинарник не запускается"
}

pick_sni() {
  local best="" best_ms=999999 out ms d
  for d in $CANDIDATES; do
    out=$(timeout 20 "$BIN" check "$d" 2>/dev/null) || continue
    ms=$(sed -n 's/.*handshake=\([0-9]*\)ms.*/\1/p' <<<"$out")
    if [[ -n $ms && $ms -lt $best_ms ]]; then
      best=$d
      best_ms=$ms
    fi
  done
  [[ -n $best ]] || die "ни один сайт из списка не подошёл, укажите свой: --sni example.com"
  echo "$best"
}

public_ip() { # $1 = 4 or 6
  local url ip
  for url in "https://api64.ipify.org" "https://ifconfig.co" "https://icanhazip.com"; do
    ip=$(curl "-$1" -fsS --max-time 6 "$url" 2>/dev/null | tr -d '[:space:]') || continue
    if { [[ $1 == 4 ]] && [[ $ip =~ ^[0-9]+(\.[0-9]+){3}$ ]]; } ||
      { [[ $1 == 6 ]] && [[ $ip =~ ^[0-9a-fA-F:]+$ && $ip == *:* ]]; }; then
      echo "$ip"
      return
    fi
  done
}

write_unit() {
  cat >"$UNIT" <<EOF
[Unit]
Description=rrvpn (VLESS + REALITY server)
After=network-online.target
Wants=network-online.target

[Service]
User=rrvpn
Group=rrvpn
ExecStart=$BIN run -c $CONF
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
}

tune_network() {
  modprobe tcp_bbr 2>/dev/null || true
  {
    if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
      echo "net.core.default_qdisc = fq"
      echo "net.ipv4.tcp_congestion_control = bbr"
    fi
    echo "net.ipv4.tcp_slow_start_after_idle = 0"
    echo "net.ipv4.tcp_mtu_probing = 1"
    echo "net.core.rmem_max = 16777216"
    echo "net.core.wmem_max = 16777216"
    echo "net.ipv4.tcp_rmem = 4096 131072 16777216"
    echo "net.ipv4.tcp_wmem = 4096 65536 16777216"
    echo "net.core.somaxconn = 4096"
    echo "fs.pipe-user-pages-soft = 262144"
  } >"$SYSCTL"
  sysctl -q -p "$SYSCTL" 2>/dev/null || warn "часть настроек ядра не применилась (контейнерный VPS?)"
}

open_firewall() {
  if command -v ufw >/dev/null && grep -q '^Status: active' <<<"$(ufw status 2>/dev/null)"; then
    ufw allow "$1/tcp" >/dev/null
    say "порт $1/tcp открыт в ufw"
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --add-port="$1/tcp"
    firewall-cmd -q --reload
    say "порт $1/tcp открыт в firewalld"
  fi
}

main() {
  local port="" sni="" addresses=() remove=0 upstream="" direct=0
  while [[ $# -gt 0 ]]; do
    case $1 in
      --port) port=${2:?}; shift 2 ;;
      --sni) sni=${2:?}; shift 2 ;;
      --address) addresses+=("${2:?}"); shift 2 ;;
      --upstream) upstream=${2:?}; shift 2 ;;
      --direct) direct=1; shift ;;
      --uninstall) remove=1; shift ;;
      *) die "неизвестный параметр $1 (ссылку после --upstream берите в одинарные кавычки)" ;;
    esac
  done
  [[ $EUID -eq 0 ]] || die "запустите через sudo"
  command -v systemctl >/dev/null || die "нужен systemd"
  if [[ $remove == 1 ]]; then
    uninstall
    return
  fi
  [[ -z $upstream || $direct == 0 ]] || die "укажите что-то одно: --upstream или --direct"
  if [[ -n $upstream && ! ($upstream == vless://*type=xhttp*) ]]; then
    die "--upstream: нужна ссылка …-xhttp-… выходного сервера целиком, в одинарных кавычках"
  fi
  [[ -z $port || ($port =~ ^[0-9]+$ && $port -ge 1 && $port -le 65535) ]] || die "неверный порт"
  if ! command -v curl >/dev/null; then
    apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null
  fi

  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT

  if [[ ! -f $CONF ]] && command -v ss >/dev/null && [[ -n $(ss -Hltn "sport = :${port:-443}") ]]; then
    die "порт ${port:-443} занят; освободите его или укажите другой: --port 8443"
  fi

  say "Устанавливаю rrvpn"
  fetch_binary
  if [[ -n $upstream ]] && ! grep -q -- '--upstream' <<<"$("$TMP/rrvpn" help)"; then
    die "эта версия бинарника не умеет каскад"
  fi
  install -m 755 "$TMP/rrvpn" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  id rrvpn >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin rrvpn
  install -d -m 750 -o root -g rrvpn "$DIR"
  # REALITY refuses clients whose clock differs by more than two minutes.
  timedatectl set-ntp true 2>/dev/null || true

  if [[ -f $CONF ]]; then
    say "Настройки уже есть: ключи и пользователи сохранены"
    local changes=() a
    if [[ -n $sni ]]; then
      timeout 20 "$BIN" check "$sni" || die "$sni не подходит (нужны TLS 1.3 и HTTP/2)"
      changes+=(--sni "$sni")
    fi
    [[ -n $port ]] && changes+=(--port "$port")
    for a in "${addresses[@]}"; do changes+=(--address "$a"); done
    if [[ ${#changes[@]} -gt 0 ]]; then
      "$BIN" set "${changes[@]}" -c "$CONF"
      say "Настройки изменены: импортируйте новые ссылки в клиентах"
    fi
    # Cascade settings do not affect client links.
    if [[ -n $upstream ]]; then
      "$BIN" set --upstream "$upstream" -c "$CONF"
    elif [[ $direct == 1 ]]; then
      "$BIN" set --direct -c "$CONF"
      say "Каскад отключён: сервер выходит в интернет напрямую"
    fi
  else
    if [[ -z $sni ]]; then
      say "Подбираю сайт для маскировки"
      sni=$(pick_sni)
    else
      timeout 20 "$BIN" check "$sni" || die "$sni не подходит (нужны TLS 1.3 и HTTP/2)"
    fi
    say "Маскировка под $sni"
    if [[ ${#addresses[@]} -eq 0 ]]; then
      local v4 v6
      v4=$(public_ip 4)
      v6=$(public_ip 6)
      [[ -n $v4 ]] && addresses+=("$v4")
      [[ -n $v6 ]] && addresses+=("$v6")
      [[ ${#addresses[@]} -gt 0 ]] || die "не удалось определить внешний IP, укажите --address"
      [[ -n $v6 ]] || warn "у сервера нет IPv6: через VPN будут открываться только IPv4-адреса"
    fi
    local args=() a
    for a in "${addresses[@]}"; do args+=(--address "$a"); done
    [[ -n $upstream ]] && args+=(--upstream "$upstream")
    "$BIN" init --sni "$sni" --port "${port:-443}" "${args[@]}" -c "$CONF" >/dev/null
  fi
  chown root:rrvpn "$CONF"
  chmod 640 "$CONF"

  tune_network
  write_unit
  systemctl daemon-reload
  systemctl enable -q rrvpn
  systemctl restart rrvpn
  sleep 1
  if ! systemctl is-active -q rrvpn; then
    journalctl -u rrvpn -n 20 --no-pager >&2 || true
    die "сервис не запустился"
  fi
  port=$(sed -n 's/^listen = ".*:\([0-9]*\)"$/\1/p' "$CONF")
  open_firewall "$port"

  if grep -q '^upstream = ' "$CONF"; then
    say "Каскад: проверяю выход через второй сервер"
    if "$BIN" test-upstream -c "$CONF"; then
      say "Это входной сервер: сайты будут видеть IP выходного"
    else
      warn "выходной сервер не отвечает, VPN не заработает, пока это не исправлено."
      warn "Проверьте, что на нём запущен rrvpn и открыт порт, ссылка скопирована целиком"
      warn "и пользователь из неё добавлен (после adduser нужен systemctl restart rrvpn)."
    fi
  fi

  say "Готово. Импортируйте любую ссылку в v2rayN / v2rayNG / Hiddify:"
  "$BIN" links -c "$CONF"
  echo
  echo "QR-коды:         sudo rrvpn links --qr"
  echo "Новый клиент:    sudo rrvpn adduser ИМЯ && sudo systemctl restart rrvpn"
  echo "Если у хостера есть свой firewall, откройте в нём TCP-порт $port."
}

main "$@"
