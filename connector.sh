#!/bin/sh
set -eu

once=false
if [ "${1:-}" = "--once" ]; then
    once=true
    shift
fi

if [ "$#" -ne 4 ]; then
    echo "Usage: $0 [--once] user@relay web-listener-port ssh-listener-port linux-https-port" >&2
    exit 2
fi

relay=$1
web_listener=$2
ssh_listener=$3
https_port=$4

valid_port() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

for port in "$web_listener" "$ssh_listener" "$https_port"; do
    if ! valid_port "$port"; then
        echo "Invalid forwarding port: $port" >&2
        exit 2
    fi
done

ssh_identity=${GATEWAY_SSH_IDENTITY_FILE:-}
ssh_known_hosts=${GATEWAY_SSH_KNOWN_HOSTS_FILE:-}
if [ -n "$ssh_identity" ] && [ ! -r "$ssh_identity" ]; then
    echo "The configured SSH identity file is unreadable." >&2
    exit 2
fi
if [ -n "$ssh_known_hosts" ] && [ ! -r "$ssh_known_hosts" ]; then
    echo "The configured SSH known_hosts file is unreadable." >&2
    exit 2
fi

gateway_id=${GATEWAY_ID:-}
token_file=${GATEWAY_ADDRESS_TOKEN_FILE:-}
update_relay_port=${GATEWAY_UPDATE_RELAY_PORT:-}
route_probe=${GATEWAY_ROUTE_PROBE:-}
reporting=false

if [ -n "$gateway_id$token_file$update_relay_port$route_probe" ]; then
    reporting=true
    case "$gateway_id" in
        ''|-*|*-|*[!A-Za-z0-9-]*)
            echo "Set GATEWAY_ID to the registered Gateway Access ID." >&2
            exit 2
            ;;
    esac
    if ! valid_port "$update_relay_port"; then
        echo "Set GATEWAY_UPDATE_RELAY_PORT to a valid port." >&2
        exit 2
    fi
    case "$route_probe" in
        ''|*[!0-9A-Fa-f:.]*)
            echo "Set GATEWAY_ROUTE_PROBE to the IP address of the SSH relay." >&2
            exit 2
            ;;
    esac
    if [ ! -f "$token_file" ] || [ ! -r "$token_file" ]; then
        echo "GATEWAY_ADDRESS_TOKEN_FILE must point to a readable token file." >&2
        exit 2
    fi
    update_token=$(cat -- "$token_file")
    case "$update_token" in
        *[!0-9A-Fa-f]*) update_token= ;;
    esac
    if [ "${#update_token}" -ne 64 ]; then
        echo "The gateway address token must contain 64 hex characters." >&2
        exit 2
    fi
    if ! command -v ip >/dev/null 2>&1; then
        echo "Gateway address reporting requires ip." >&2
        exit 2
    fi
    if command -v curl >/dev/null 2>&1; then
        http_client=curl
    elif command -v curl_cli >/dev/null 2>&1; then
        http_client=curl_cli
    else
        echo "Gateway address reporting requires curl or Check Point Gaia curl_cli." >&2
        exit 2
    fi
    report_directory=$(mktemp -d "${TMPDIR:-/tmp}/gateway-access.XXXXXXXX")
    report_socket=$report_directory/report.sock
    trap 'rm -f -- "$report_socket"; rmdir -- "$report_directory"' EXIT
    trap 'exit 143' HUP INT TERM
fi

run_ssh() {
    if [ -n "$ssh_identity" ] && [ -n "$ssh_known_hosts" ]; then
        set -- -F /dev/null -o IdentityAgent=none "$@"
    fi
    if [ -n "$ssh_identity" ]; then
        set -- -i "$ssh_identity" -o IdentitiesOnly=yes "$@"
    fi
    if [ -n "$ssh_known_hosts" ]; then
        set -- -o "UserKnownHostsFile=\"$ssh_known_hosts\"" -o GlobalKnownHostsFile=/dev/null \
            -o "HostKeyAlias=${relay##*@}" -o VerifyHostKeyDNS=no -o UpdateHostKeys=no "$@"
    fi
    # Enrollment requests both forwards through its private control socket to confirm setup.
    if [ -n "${GATEWAY_SSH_CONTROL_SOCKET:-}" ]; then
        set -- -M -S "$GATEWAY_SSH_CONTROL_SOCKET" -o ControlPersist=no "$@"
    else
        set -- -R "127.0.0.1:$web_listener:127.0.0.1:$https_port" -R "127.0.0.1:$ssh_listener:127.0.0.1:22" "$@"
    fi
    exec ssh -NT -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o ExitOnForwardFailure=yes -o ConnectTimeout=10 \
        -o ServerAliveInterval=20 -o ServerAliveCountMax=3 "$@" -- "$relay"
}

post_address() {
    status=$(printf 'header = "Authorization: Bearer %s"\n' "$update_token" |
        "$http_client" -q --config - --unix-socket "$report_socket" --noproxy '*' --silent --max-time 5 --output /dev/null --write-out '%{http_code}' \
            --header "Content-Type: application/json" --data-binary "{\"ip\":\"$1\"}" \
            "http://localhost/api/gateways/$gateway_id/address") || return 1
    case "$status" in 2[0-9][0-9]) return 0 ;; esac
    return 1
}

report_addresses() {
    sleep_pid=
    trap 'if [ -n "$sleep_pid" ]; then kill "$sleep_pid" 2>/dev/null || true; fi; exit 0' HUP INT TERM
    last_address=
    while :; do
        address=$(ip -o route get "$route_probe" 2>/dev/null |
            awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
        case "$address" in
            ''|*[!0-9A-Fa-f:.]*) address= ;;
        esac
        if [ -n "$address" ] && post_address "$address"; then
            if [ "$address" != "$last_address" ]; then
                echo "Reported gateway address $address"
            fi
            last_address=$address
        else
            if [ "$last_address" != unavailable ]; then
                echo "Gateway address update unavailable. Retrying while the tunnel is running." >&2
            fi
            last_address=unavailable
        fi
        sleep 15 &
        sleep_pid=$!
        wait "$sleep_pid"
        sleep_pid=
    done
}

connect_with_updates() {
    run_ssh -o StreamLocalBindUnlink=yes -L "$report_socket:127.0.0.1:$update_relay_port" &
    ssh_pid=$!
    report_addresses &
    reporter_pid=$!
    trap 'kill "$ssh_pid" "$reporter_pid" 2>/dev/null || true; wait "$ssh_pid" "$reporter_pid" 2>/dev/null || true; exit 143' HUP INT TERM
    result=0
    wait "$ssh_pid" || result=$?
    kill "$reporter_pid" 2>/dev/null || true
    wait "$reporter_pid" || true
    trap 'exit 143' HUP INT TERM
    return "$result"
}

if "$reporting"; then
    if "$once"; then
        connect_with_updates
    else
        while :; do
            connect_with_updates || true
            sleep 5
        done
    fi
elif "$once"; then
    run_ssh
else
    while :; do
        (run_ssh) || true
        sleep 5
    done
fi
