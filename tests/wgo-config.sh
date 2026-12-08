#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  sudo ./tests/wgo-config.sh up <config.conf> [interface]
  sudo ./tests/wgo-config.sh down <config.conf> [interface]

Examples:
  sudo ./tests/wgo-config.sh up /path/wg0-client-user1.conf wgo0
  sudo ./tests/wgo-config.sh down /path/wg0-client-user1.conf wgo0
EOF
}

if [[ $EUID -ne 0 ]]; then
    echo "Error: run this script as root or with sudo." >&2
    exit 1
fi

if [[ $# -lt 2 ]]; then
    usage
    exit 1
fi

action=$1
config=$(readlink -f "$2")
interface=${3:-wg0}

if [[ $interface =~ [^a-zA-Z0-9_.-] || ${#interface} -gt 15 ]]; then
    echo "Error: invalid interface name: $interface" >&2
    exit 1
fi

for command in wg wg-quick ip; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "Error: command '$command' not found. Install wireguard-tools and iproute2." >&2
        exit 1
    fi
done

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
project_dir=$(cd "$script_dir/.." && pwd)
binary=${WIREGUARD_GO_BINARY:-$project_dir/wireguard-go}

if [[ $action == "up" ]]; then
    if [[ ! -f $config ]]; then
        echo "Error: configuration file not found: $config" >&2
        exit 1
    fi
    if [[ ! -x $binary ]]; then
        echo "Error: executable not found: $binary" >&2
        echo "Build HiddenWG on this machine: make" >&2
        exit 1
    fi

    install -d -m 0700 /etc/wireguard
    install -m 0600 "$config" "/etc/wireguard/$interface.conf"

    export WG_QUICK_USERSPACE_IMPLEMENTATION="$binary"

    # wg-quick normally creates a kernel interface first whenever the
    # WireGuard kernel module is installed. Intercept only its `ip link add
    # ... type wireguard` probe so wg-quick falls back to the userspace binary.
    ip_real=$(command -v ip)
    ip_wrapper_dir=$(mktemp -d)
    chmod 0700 "$ip_wrapper_dir"
    cat >"$ip_wrapper_dir/ip" <<EOF
#!/usr/bin/env bash
set -e
if [[ \$* =~ ^link[[:space:]]+add[[:space:]]+dev[[:space:]]+[^[:space:]]+[[:space:]]+type[[:space:]]+wireguard$ ]]; then
    exit 1
fi
exec "$ip_real" "\$@"
EOF
    chmod 0700 "$ip_wrapper_dir/ip"
    export PATH="$ip_wrapper_dir:$PATH"
    trap 'rm -rf "$ip_wrapper_dir"' EXIT

    wg-quick up "$interface"
    rm -rf "$ip_wrapper_dir"
    trap - EXIT

    echo "Userspace implementation: $binary"
    echo "Interface started: $interface"
    wg show "$interface" 2>/dev/null || true
elif [[ $action == "down" ]]; then
    export WG_QUICK_USERSPACE_IMPLEMENTATION="$binary"
    wg-quick down "$interface" 2>/dev/null || {
        if ip link show dev "$interface" >/dev/null 2>&1; then
            ip link delete dev "$interface"
        fi
    }
    rm -f "/etc/wireguard/$interface.conf"
    echo "Interface stopped: $interface"
else
    usage
    exit 1
fi
