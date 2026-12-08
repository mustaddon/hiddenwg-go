#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  sudo ./tests/wgo-config.sh up <config.conf> [interface]
  sudo ./tests/wgo-config.sh down <config.conf> [interface]

Examples:
  sudo ./tests/wgo-config.sh up /path/wg0-client-user1.conf wg0
  sudo ./tests/wgo-config.sh down /path/wg0-client-user1.conf wg0
EOF
}

if [[ $EUID -ne 0 ]]; then
    echo "Ошибка: запустите скрипт через sudo/root." >&2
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
    echo "Ошибка: некорректное имя интерфейса: $interface" >&2
    exit 1
fi

for command in wg wg-quick ip; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "Ошибка: команда '$command' не найдена. Установите wireguard-tools и iproute2." >&2
        exit 1
    fi
done

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
project_dir=$(cd "$script_dir/.." && pwd)
binary=${WIREGUARD_GO_BINARY:-$project_dir/wireguard-go}

if [[ $action == "up" ]]; then
    if [[ ! -f $config ]]; then
        echo "Ошибка: файл конфигурации не найден: $config" >&2
        exit 1
    fi
    if [[ ! -x $binary ]]; then
        echo "Ошибка: исполняемый файл не найден: $binary" >&2
        echo "На этой машине соберите HiddenWG: make" >&2
        exit 1
    fi

    install -d -m 0700 /etc/wireguard
    install -m 0600 "$config" "/etc/wireguard/$interface.conf"

    export WG_QUICK_USERSPACE_IMPLEMENTATION="$binary"
    wg-quick up "$interface"

    echo "Подключение поднято: $interface"
    wg show "$interface" 2>/dev/null || true
elif [[ $action == "down" ]]; then
    export WG_QUICK_USERSPACE_IMPLEMENTATION="$binary"
    wg-quick down "$interface" 2>/dev/null || {
        if ip link show dev "$interface" >/dev/null 2>&1; then
            ip link delete dev "$interface"
        fi
    }
    rm -f "/etc/wireguard/$interface.conf"
    echo "Подключение остановлено: $interface"
else
    usage
    exit 1
fi
