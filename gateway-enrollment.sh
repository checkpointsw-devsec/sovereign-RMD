#!/bin/sh
set -eu
export LC_ALL=C
umask 077
public_ip_lookup=${GATEWAY_PUBLIC_IP_LOOKUP-https://api64.ipify.org}

fail() {
    printf '%s\n' "$*" >&2
    exit 2
}

usage() {
    fail "Usage: $0 prepare ID [GATEWAY_SSH_HOST_PUBLIC_KEY_FILE] | connect [--once] INVITE | enroll [--once] PROFILE | unregister PROFILE"
}

valid_id() {
    case "$1" in ''|-*|*-|*[!A-Za-z0-9-]*) return 1 ;; esac
    [ "${#1}" -le 63 ]
}

valid_port() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_hostname() {
    printf '%s\n' "$1" | awk -F. '
        length($0) > 253 { exit 1 }
        {
            if (NF == 0) exit 1
            for (i = 1; i <= NF; i++) {
                if (length($i) > 63 || $i !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/) exit 1
            }
        }
    '
}

key_paths() {
    valid_id "$1" || fail 'Use a registered gateway ID such as lab.'
    ssh_dir="${HOME:?HOME is not set}/.ssh"
    identity="$ssh_dir/gateway-access-$1"
    known_hosts="$ssh_dir/gateway-access-$1.known_hosts"
}

create_identity() (
    staged_key=$(mktemp -d "$ssh_dir/.gateway-access-key.XXXXXXXX")
    trap 'rm -f -- "$staged_key/id" "$staged_key/id.pub"; rmdir -- "$staged_key"' EXIT
    ssh-keygen -q -t ed25519 -N '' -f "$staged_key/id" -C "gateway-access-$id" >&2
    if ln -- "$staged_key/id" "$identity" 2>/dev/null; then
        ln -- "$staged_key/id.pub" "$identity.pub" 2>/dev/null || true
    fi
)

prepare() {
    [ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
    id=$1
    key_paths "$id"
    host_public_key=${2:-/etc/ssh/ssh_host_ed25519_key.pub}
    [ -r "$host_public_key" ] || fail 'The gateway SSH host public key is missing or unreadable. Pass its path as the second argument.'
    host_key_info=$(ssh-keygen -lf "$host_public_key" -E sha256) || fail 'Could not read the gateway SSH host key.'
    fingerprint=$(printf '%s\n' "$host_key_info" | awk '{print $2}')
    case "$fingerprint" in
        SHA256:*) fingerprint_body=${fingerprint#SHA256:} ;;
        *) fail 'Expected a SHA-256 gateway SSH host fingerprint.' ;;
    esac
    case "$fingerprint_body" in *[!A-Za-z0-9+/]*) fail 'Invalid gateway SSH host fingerprint.' ;; esac
    [ "${#fingerprint_body}" -eq 43 ] || fail 'Invalid gateway SSH host fingerprint.'

    mkdir -p -- "$ssh_dir"
    if [ ! -e "$identity" ] && [ ! -L "$identity" ]; then
        # With a retained automatic credential, a lost private key can be replaced.
        if [ -n "${profile_identity_mode:-}" ] && [ -f "${device_secret_file:-}" ] &&
            [ ! -L "$device_secret_file" ] && [ -f "$identity.pub" ] && [ ! -L "$identity.pub" ]; then
            rm -f -- "$identity.pub"
        fi
        [ ! -e "$identity.pub" ] && [ ! -L "$identity.pub" ] || fail 'A public enrollment key exists without its private key.'
        create_identity
    fi
    [ -f "$identity" ] && [ ! -L "$identity" ] || fail 'Invalid dedicated gateway key file.'
    public_key=$(ssh-keygen -y -P '' -f "$identity") || fail 'Could not read the dedicated gateway key.'
    read -r key_type key_data unused <<EOF
$public_key
EOF
    [ "$key_type" = ssh-ed25519 ] || fail 'Expected a dedicated Ed25519 gateway key.'
    case "$key_data" in ''|*[!A-Za-z0-9+/=]*) fail 'Invalid dedicated gateway public key.' ;; esac
    printf '{"id":"%s","sshFingerprint":"%s","tunnelPublicKey":"%s %s"}\n' "$id" "$fingerprint" "$key_type" "$key_data"
}

read_invite() {
    IFS= read -r version && IFS= read -r id && IFS= read -r relay &&
        IFS= read -r relay_key && IFS= read -r web_tunnel_port &&
        IFS= read -r ssh_tunnel_port && { IFS= read -r web_port || [ -n "$web_port" ]; } ||
        fail 'Incomplete gateway enrollment file.'
    if IFS= read -r extra || [ -n "$extra" ]; then
        fail 'Unexpected data after the gateway enrollment fields.'
    fi

    cr=$(printf '\r')
    version=${version%"$cr"}
    id=${id%"$cr"}
    relay=${relay%"$cr"}
    relay_key=${relay_key%"$cr"}
    web_tunnel_port=${web_tunnel_port%"$cr"}
    ssh_tunnel_port=${ssh_tunnel_port%"$cr"}
    web_port=${web_port%"$cr"}
}

load_invite() {
    read_invite < "$1"
    [ "$version" = gateway-access-v1 ] || fail 'Unsupported gateway enrollment file.'
    key_paths "$id"

    case "$relay" in *@*) ;; *) fail 'Expected an SSH target in the form user@host.' ;; esac
    relay_user=${relay%%@*}
    relay_host=${relay#*@}
    case "$relay_user" in ''|-*|*[!A-Za-z0-9_.-]*) fail 'Invalid SSH tunnel account.' ;; esac
    valid_hostname "$relay_host" || fail 'Invalid SSH tunnel hostname or IPv4 address.'

    key_type=${relay_key%% *}
    key_data=${relay_key#* }
    case "$key_type" in
        ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) ;;
        *) fail 'Invalid SSH server host key type.' ;;
    esac
    case "$key_data" in ''|*[!A-Za-z0-9+/=]*) fail 'Invalid SSH server host key.' ;; esac
    valid_port "$web_tunnel_port" && valid_port "$ssh_tunnel_port" && valid_port "$web_port" ||
        fail 'Invalid port in the gateway enrollment file.'
    [ "$web_tunnel_port" -ne "$ssh_tunnel_port" ] || fail 'Tunnel ports must be different.'
    [ -f "$identity" ] && [ ! -L "$identity" ] || fail 'Prepare this gateway enrollment before connecting.'
}

write_invite_pin() (
    staged_pin=$(mktemp "$ssh_dir/.gateway-access-pin.XXXXXXXX")
    trap 'rm -f -- "$staged_pin"' EXIT
    printf '%s %s\n' "$key_type" "$key_data" > "$staged_pin"
    ssh-keygen -lf "$staged_pin" -E sha256 >/dev/null || fail 'Could not parse the SSH server host key.'
    printf '%s %s %s\n' "$relay_host" "$key_type" "$key_data" > "$staged_pin"
    [ ! -d "$known_hosts" ] || fail 'The dedicated SSH host key file path is a directory.'
    mv -f -- "$staged_pin" "$known_hosts"
)

configure_invite() {
    load_invite "$1"
    if [ -n "${GATEWAY_ID:-}" ] && [ "$GATEWAY_ID" != "$id" ]; then
        fail 'The reporting gateway ID differs from the enrollment file.'
    fi
    write_invite_pin
    if [ -n "${GATEWAY_ADDRESS_TOKEN_FILE:-}${GATEWAY_UPDATE_RELAY_PORT:-}${GATEWAY_ROUTE_PROBE:-}" ]; then
        GATEWAY_ID=$id
        export GATEWAY_ID
    fi
    GATEWAY_SSH_IDENTITY_FILE=$identity
    GATEWAY_SSH_KNOWN_HOSTS_FILE=$known_hosts
    export GATEWAY_SSH_IDENTITY_FILE GATEWAY_SSH_KNOWN_HOSTS_FILE
    connector_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
}

connect_transport() {
    mode=$1
    set -- "$relay" "$web_tunnel_port" "$ssh_tunnel_port" "$web_port"
    if [ -n "$mode" ]; then
        set -- "$mode" "$@"
    fi
    exec sh "$connector_dir/connector.sh" "$@"
}

connect_gateway() {
    mode=
    if [ "${1:-}" = --once ]; then
        mode=--once
        shift
    fi
    [ "$#" -eq 1 ] || usage
    configure_invite "$1"
    connect_transport "$mode"
}

valid_enrollment_origin() {
    case "$1" in https://*) authority=${1#https://} ;; *) return 1 ;; esac
    case "$authority" in
        \[*\]*)
            host=${authority#\[}
            host=${host%%\]*}
            case "$host" in ''|*[!0-9A-Fa-f:.]*) return 1 ;; esac
            port_suffix=${authority#*\]}
            ;;
        *)
            host=${authority%%:*}
            valid_hostname "$host" || return 1
            port_suffix=${authority#"$host"}
            ;;
    esac
    case "$port_suffix" in
        '') return 0 ;;
        :*) valid_port "${port_suffix#:}" ;;
        *) return 1 ;;
    esac
}

load_profile() {
    profile_id=
    profile_url=
    profile_secret_file=
    profile_ca=
    profile_host_key=
    profile_identity_mode=
    profile_interface=
    global_identity_mode=
    global_secret=
    automatic_profile_id=
    cr=$(printf '\r')
    bom=$(printf '\357\273\277')
    [ -f "$1" ] && [ -r "$1" ] || fail 'The gateway enrollment profile is unreadable.'
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%"$cr"}
        line=${line#"$bom"}
        case "$line" in ''|\#*) continue ;; esac
        key=${line%%=*}
        value=${line#*=}
        [ "$line" != "$value" ] && [ -n "$value" ] || fail 'Use nonempty KEY=value fields in the gateway profile.'
        case "$key" in
            GATEWAY_ID) [ -z "$profile_id" ] || fail "Duplicate profile field: $key"; profile_id=$value ;;
            ENROLLMENT_URL) [ -z "$profile_url" ] || fail "Duplicate profile field: $key"; profile_url=${value%/} ;;
            ENROLLMENT_SECRET_FILE) [ -z "$profile_secret_file" ] || fail "Duplicate profile field: $key"; profile_secret_file=$value ;;
            ENROLLMENT_CA_FILE) [ -z "$profile_ca" ] || fail "Duplicate profile field: $key"; profile_ca=$value ;;
            GATEWAY_SSH_HOST_PUBLIC_KEY_FILE) [ -z "$profile_host_key" ] || fail "Duplicate profile field: $key"; profile_host_key=$value ;;
            ENROLLMENT_IDENTITY_MODE) [ -z "$profile_identity_mode" ] || fail "Duplicate profile field: $key"; profile_identity_mode=$value ;;
            ENROLLMENT_INTERFACE) [ -z "$profile_interface" ] || fail "Duplicate profile field: $key"; profile_interface=$value ;;
            *) fail "Unknown enrollment profile field: $key" ;;
        esac
    done < "$1"
    key_paths "$profile_id"
    valid_enrollment_origin "$profile_url" || fail 'Set ENROLLMENT_URL to an HTTPS origin without a path.'
    [ -f "$profile_secret_file" ] && [ -r "$profile_secret_file" ] || fail 'Set ENROLLMENT_SECRET_FILE to a readable token file.'
    [ -z "$profile_ca" ] || { [ -f "$profile_ca" ] && [ -r "$profile_ca" ]; } || fail 'The enrollment CA file is unreadable.'
    profile_secret=$(cat -- "$profile_secret_file")
    profile_secret=${profile_secret%"$cr"}
    case "$profile_secret" in *[!0-9A-Fa-f]*) profile_secret= ;; esac
    [ "${#profile_secret}" -eq 64 ] || fail 'The enrollment token must contain 64 hex characters.'
    if [ -n "$profile_identity_mode" ]; then
        case "$profile_identity_mode" in
            public-ipv4|interface-ipv4|interface-mac) ;;
            *) fail 'Unknown automatic enrollment identity mode.' ;;
        esac
        case "$profile_interface" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.:-]*) fail 'Invalid enrollment interface name.' ;; esac
        [ "${#profile_interface}" -le 32 ] || fail 'Invalid enrollment interface name.'
        global_identity_mode=$profile_identity_mode
        global_secret=$profile_secret
        automatic_profile_id=$profile_id
        automatic_identity=$identity
        assigned_file="$identity.assigned"
        device_secret_file="$identity.token"
        if [ -e "$assigned_file" ] || [ -L "$assigned_file" ]; then
            [ -f "$assigned_file" ] && [ ! -L "$assigned_file" ] || fail 'Invalid saved automatic gateway identity.'
            IFS= read -r profile_id < "$assigned_file"
            key_paths "$profile_id"
            [ -f "$device_secret_file" ] && [ ! -L "$device_secret_file" ] ||
                fail 'The gateway device credential is missing. Ask an administrator for an individual replacement bundle.'
            profile_secret=$(cat -- "$device_secret_file")
            case "$profile_secret" in ''|*[!A-Fa-f0-9]*) fail 'Invalid gateway device credential.' ;; esac
            [ "${#profile_secret}" -eq 64 ] || fail 'Invalid gateway device credential.'
            profile_identity_mode=
        fi
    fi
    if command -v curl >/dev/null 2>&1; then
        http_client=curl
    elif command -v curl_cli >/dev/null 2>&1; then
        http_client=curl_cli
    else
        fail 'Gateway enrollment requires curl or Check Point Gaia curl_cli.'
    fi
    invite_file="$identity.invite"
    enrollment_json="{\"id\":\"$profile_id\"}"
}

gateway_api() {
    api_route=$1
    api_output=$2
    api_timeout=30
    case "$api_route" in /lease|/automatic/access-tags) api_timeout=10 ;; esac
    shift 2
    if [ -n "$profile_ca" ]; then
        set -- --cacert "$profile_ca" "$@"
    fi
    printf 'header = "Authorization: Bearer %s"\n' "$profile_secret" |
        "$http_client" -q --config - --proto '=https' --connect-timeout 5 --max-time "$api_timeout" --max-filesize 4096 \
            --silent --show-error --output "$api_output" --write-out '%{http_code}' \
            --header 'Content-Type: application/json' "$@" -- "$profile_url/api/enroll$api_route"
}

reported_hostname() {
    value=$(hostname 2>/dev/null || uname -n 2>/dev/null || true)
    case "$value" in ''|*[!A-Za-z0-9.-]*) return 0 ;; esac
    if valid_hostname "$value"; then printf '%s' "$value"; fi
}

signal_owned_child() {
    case "$1" in ''|*[!0-9]*) return 0 ;; esac
    [ -n "$2" ] || return 0
    # A remembered PID may already belong to a different process after the child exits.
    {
        while read -r field value _; do
            case "$field:$value" in
                State:Z|State:X|State:x) return 0 ;;
                PPid:*)
                    if [ "$value" = "$2" ]; then kill "${3:--TERM}" "$1" || true; fi
                    return 0
                    ;;
            esac
        done < "/proc/$1/status"
    } 2>/dev/null || true
}

stop_child() {
    [ -n "$1" ] || return 0
    if { read -r owner_pid _ < /proc/self/stat; } 2>/dev/null; then
        signal_owned_child "$1" "$owner_pid"
        wait "$1" 2>/dev/null || true
    fi
}

# Gaia's SSL port is authoritative when available. Probe only the local UI,
# and use a small candidate list on gateways without the Gaia setting.
bounded_command() (
    seconds=$1
    shift
    if command -v timeout >/dev/null 2>&1; then
        exec timeout -k 1 "$seconds" "$@"
    fi

    { read -r command_owner _ < /proc/self/stat; } 2>/dev/null || return 1
    "$@" </dev/null &
    command_pid=$!
    (
        sleep "$seconds" &
        timer_pid=$!
        trap 'stop_child "$timer_pid"; exit 0' HUP INT TERM
        wait "$timer_pid" || exit 0
        signal_owned_child "$command_pid" "$command_owner" -KILL
    ) &
    watchdog_pid=$!
    trap 'signal_owned_child "$command_pid" "$command_owner" -KILL; stop_child "$watchdog_pid"; exit 143' HUP INT TERM
    result=0
    wait "$command_pid" || result=$?
    stop_child "$watchdog_pid"
    exit "$result"
)

gaia_https_port() {
    command -v clish >/dev/null 2>&1 || return 0
    bounded_command 2 clish -c 'show web ssl-port' 2>/dev/null | awk '
        /^[[:space:]]*[0-9]+[[:space:]]*$/ { print $1; exit }
        tolower($0) ~ /ssl[- ]*port/ {
            if (match($0, /[0-9]+[[:space:]]*$/)) {
                port = substr($0, RSTART, RLENGTH)
                sub(/[[:space:]]*$/, "", port)
                print port
                exit
            }
        }'
}

https_fingerprint() {
    bounded_command 3 "$tls_tool" s_client -connect "127.0.0.1:$1" </dev/null 2>/dev/null |
        "$tls_tool" x509 -noout -fingerprint -sha256 2>/dev/null |
        awk -F= 'tolower($1) ~ /fingerprint$/ {
            if (split($2, bytes, ":") != 32) exit
            for (i = 1; i <= 32; i++) {
                if (bytes[i] !~ /^[0-9A-Fa-f][0-9A-Fa-f]$/) exit
            }
            print toupper($2)
            exit
        }'
}

https_identity_fields() (
    candidate=${GATEWAY_HTTPS_PORT:-}
    if [ -z "$candidate" ]; then candidate=$(gaia_https_port); fi
    if valid_port "$candidate"; then
        # The Gaia setting and explicit override identify the intended service.
        # Avoid switching to another listener if this service is temporarily down.
        set -- "$candidate"
    elif [ -n "${GATEWAY_HTTPS_PORT:-}" ]; then
        return 0
    else
        set -- 443 4434 8443
    fi

    if command -v cpopenssl >/dev/null 2>&1; then
        tls_tool=cpopenssl
    elif command -v openssl >/dev/null 2>&1; then
        tls_tool=openssl
    else
        return 0
    fi
    for candidate do
        fingerprint=$(https_fingerprint "$candidate")
        if [ -n "$fingerprint" ]; then
            port=$(printf '%s\n' "$candidate" | awk '{ printf "%d", $0 }')
            printf ',"webHttpsPort":%s,"webCertificateFingerprint":"%s"' "$port" "$fingerprint"
            return 0
        fi
    done
)

public_ip_lookup_enabled() {
    case "$public_ip_lookup" in https://?*) return 0 ;; *) return 1 ;; esac
}

public_ip_address() {
    family=$1
    public_ip_lookup_enabled || return 0

    if [ "$http_client" = curl_cli ] && [ -n "${CPDIR:-}" ] && [ -r "$CPDIR/conf/ca-bundle.crt" ]; then
        set -- --cacert "$CPDIR/conf/ca-bundle.crt"
    else
        set --
    fi
    address=$("$http_client" -q "-$family" --proto '=https' --noproxy '*' --fail --silent \
        --connect-timeout 2 --max-time 3 --max-filesize 128 "$@" -- "$public_ip_lookup" 2>/dev/null) || return 0

    if [ "$family" = 4 ]; then
        case "$address" in ''|*[!0-9.]*) return 0 ;; esac
        printf '%s\n' "$address" | awk -F. '
            NF == 4 {
                for (i = 1; i <= NF; i++) {
                    if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i) > 3 || $i > 255) exit
                }
                printf "%s", $0
            }'
    else
        case "$address" in ''|*[!0-9A-Fa-f:]*) return 0 ;; esac
        printf '%s\n' "$address" | awk '
            function groups(side, parts, n, i) {
                if (!length(side)) return 0
                n = split(side, parts, ":")
                for (i = 1; i <= n; i++) {
                    if (parts[i] !~ /^[0-9A-Fa-f]+$/ || length(parts[i]) > 4) return -1
                }
                return n
            }
            {
                compressed = index($0, "::")
                if (compressed) {
                    left = groups(substr($0, 1, compressed - 1))
                    right = groups(substr($0, compressed + 2))
                    if (left < 0 || right < 0 || left + right >= 8) exit
                } else if (groups($0) != 8) exit
                printf "%s", $0
            }'
    fi
}

reported_interface_ip() {
    command -v ip >/dev/null 2>&1 || return 0
    case "$relay_host" in
        *[!0-9.]*)
            relay_addresses=$(bounded_command 2 getent ahosts "$relay_host" 2>/dev/null |
                awk '$2 == "STREAM" && $1 ~ /^[0-9A-Fa-f:.]+$/ && !seen[$1]++ {print $1}')
            ;;
        *) relay_addresses=$relay_host ;;
    esac
    for destination in $relay_addresses; do
        source_ip=$(ip route get "$destination" 2>/dev/null |
            awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
        case "$source_ip" in
            ''|127.*|0.0.0.0|::|::1|*[!0-9A-Fa-f:.]*) continue ;;
        esac
        printf '%s' "$source_ip"
        return 0
    done
}

interface_identity() {
    if command -v ip >/dev/null 2>&1; then
        if [ "$profile_identity_mode" = interface-mac ]; then
            value=$(ip -o link show dev "$profile_interface" 2>/dev/null |
                awk '{ for (i = 1; i < NF; i++) if ($i == "link/ether") { print $(i+1); exit } }')
        else
            value=$(ip -o -4 addr show dev "$profile_interface" scope global 2>/dev/null |
                awk '{ for (i = 1; i < NF; i++) if ($i == "inet") { split($(i+1), address, "/"); print address[1]; exit } }')
        fi
    else
        value=
    fi
    if [ -z "$value" ] && command -v ifconfig >/dev/null 2>&1; then
        if [ "$profile_identity_mode" = interface-mac ]; then
            value=$(ifconfig "$profile_interface" 2>/dev/null |
                awk '{ for (i = 1; i < NF; i++) if ($i == "HWaddr" || $i == "ether") { print $(i+1); exit } }')
        else
            value=$(ifconfig "$profile_interface" 2>/dev/null |
                awk '{ for (i = 1; i < NF; i++) if ($i == "inet") { value = $(i+1); sub(/^addr:/, "", value); print value; exit } }')
        fi
    fi
    printf '%s' "$value"
}

automatic_enrollment_fields() {
    if [ "$profile_identity_mode" = public-ipv4 ]; then
        value=$(public_ip_address 4)
    else
        value=$(interface_identity)
    fi
    case "$profile_identity_mode" in
        interface-mac)
            case "$value" in ''|*[!A-Fa-f0-9:]*) fail "MAC address unavailable on $profile_interface." ;; esac
            ;;
        *)
            case "$value" in ''|*[!0-9.]*) fail "IPv4 address unavailable for $profile_identity_mode ($profile_interface)." ;; esac
            ;;
    esac
    if [ ! -e "$device_secret_file" ] && [ ! -L "$device_secret_file" ]; then
        dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n' > "$run_dir/device.token"
        [ "$(wc -c < "$run_dir/device.token")" -eq 64 ] || fail 'Could not generate a private gateway credential.'
        if ! ln -- "$run_dir/device.token" "$device_secret_file" 2>/dev/null; then
            [ -f "$device_secret_file" ] && [ ! -L "$device_secret_file" ] || fail 'Could not save the private gateway credential.'
        fi
        rm -f -- "$run_dir/device.token"
    fi
    [ -f "$device_secret_file" ] && [ ! -L "$device_secret_file" ] || fail 'Invalid private gateway credential file.'
    device_secret=$(cat -- "$device_secret_file")
    case "$device_secret" in ''|*[!A-Fa-f0-9]*) fail 'Invalid private gateway credential.' ;; esac
    [ "${#device_secret}" -eq 64 ] || fail 'Invalid private gateway credential.'
    printf ',"identityMode":"%s","interfaceName":"%s","identityValue":"%s","deviceSecret":"%s"' \
        "$profile_identity_mode" "$profile_interface" "$value" "$device_secret"
}

report_gateway_identity() {
    report_sleep_pid=
    trap 'stop_child "$report_sleep_pid"; exit 0' HUP INT TERM
    while :; do
        current_hostname=$(reported_hostname)
        current_https=$(https_identity_fields)
        {
            printf '{"id":"%s"' "$profile_id"
            if [ -n "$current_hostname" ]; then printf ',"hostname":"%s"' "$current_hostname"; fi
            printf '%s}\n' "$current_https"
        } > "$run_dir/identity.pending"
        mv -f -- "$run_dir/identity.pending" "$run_dir/identity.json"
        sleep 300 &
        report_sleep_pid=$!
        wait "$report_sleep_pid"
        report_sleep_pid=
    done
}

wait_for_public_ip_refresh() {
    bounded_command "$1" sh -c 'IFS= read -r event <&8 && printf "%s" "$event"' 2>/dev/null
}

public_ip_retry_time() {
    if { read -r uptime _ < /proc/uptime; } 2>/dev/null; then
        printf '%s' "${uptime%%.*}"
    else
        date +%s
    fi
}

public_ip_observation_time() {
    observed_at=$(date +%s000 2>/dev/null) || return 0
    case "$observed_at" in ''|0*|*[!0-9]*) return 0 ;; esac
    printf '%s' "$observed_at"
}

report_public_ips() {
    ipv4=
    ipv6=
    ipv4_observed=
    ipv6_observed=
    ipv4_due=0
    ipv6_due=0
    previous_fields=
    while :; do
        now=$(public_ip_retry_time)
        if [ "$now" -ge "$ipv4_due" ]; then
            candidate=$(public_ip_address 4)
            finished=$(public_ip_retry_time)
            ipv4_retry=$((finished + 30))
            ipv4_due=$ipv4_retry
            if [ -n "$candidate" ]; then
                ipv4=$candidate
                ipv4_observed=$(public_ip_observation_time)
                ipv4_due=$((finished + 300))
            fi
        fi
        now=$(public_ip_retry_time)
        if [ "$now" -ge "$ipv6_due" ]; then
            candidate=$(public_ip_address 6)
            finished=$(public_ip_retry_time)
            ipv6_retry=$((finished + 30))
            ipv6_due=$ipv6_retry
            if [ -n "$candidate" ]; then
                ipv6=$candidate
                ipv6_observed=$(public_ip_observation_time)
                ipv6_due=$((finished + 300))
            fi
        fi
        fields=$(if [ -n "$ipv4" ]; then printf ',"publicIpv4":"%s"' "$ipv4"; fi
            if [ -n "$ipv6" ]; then printf ',"publicIpv6":"%s"' "$ipv6"; fi
            printf '\n'
            if [ -n "$ipv4_observed" ]; then printf ',"publicIpv4ObservedAt":%s' "$ipv4_observed"; fi
            if [ -n "$ipv6_observed" ]; then printf ',"publicIpv6ObservedAt":%s' "$ipv6_observed"; fi)
        if [ "$fields" != "$previous_fields" ]; then
            printf '%s\n' "$fields" > "$run_dir/public-ip.pending"
            mv -f -- "$run_dir/public-ip.pending" "$run_dir/public-ip.fields"
            previous_fields=$fields
        fi

        due=$ipv4_due
        if [ "$ipv6_due" -lt "$due" ]; then due=$ipv6_due; fi
        delay=$((due - $(public_ip_retry_time)))
        if [ "$delay" -le 0 ]; then continue; fi
        if event=$(wait_for_public_ip_refresh "$delay"); then
            [ "$event" = refresh ] || return 0
            # A confirmed tunnel can advance a lookup while respecting each family's retry limit.
            ipv4_due=$ipv4_retry
            ipv6_due=$ipv6_retry
        else
            wait_status=$?
            case "$wait_status" in 124|137) ;; *) return "$wait_status" ;; esac
        fi
    done
}

start_public_ip_reporter() {
    public_ip_lookup_enabled || return 0
    # Keep both ends open in the parent so shutdown never blocks on a reporter that exited.
    mkfifo -- "$run_dir/public-ip-stop" || return 0
    exec 9<> "$run_dir/public-ip-stop"
    exec 8< "$run_dir/public-ip-stop"
    rm -f -- "$run_dir/public-ip-stop"
    # The reporter holds only a reader. If the parent exits, it wakes on EOF.
    (
        exec 9>&-
        report_public_ips
    ) &
    public_ip_pid=$!
    exec 8<&-
}

stop_public_ip_reporter() {
    if [ -n "$public_ip_pid" ]; then
        printf 'stop\n' >&9
        exec 9>&-
        wait "$public_ip_pid" 2>/dev/null || true
        public_ip_pid=
    fi
}

confirm_ssh_forwards() {
    waited=0
    while [ ! -S "$ssh_control_socket" ]; do
        [ "$waited" -lt 10 ] && kill -0 "$connection_pid" 2>/dev/null || return 1
        sleep 1
        waited=$((waited + 1))
    done
    bounded_command 10 ssh -F /dev/null -S "$ssh_control_socket" -O forward \
        -R "127.0.0.1:$web_tunnel_port:127.0.0.1:$web_port" \
        -R "127.0.0.1:$ssh_tunnel_port:127.0.0.1:22" -- "$relay"
}

enroll_gateway() {
    request_file="$identity.request.json"
    if [ -e "$invite_file" ] || [ -L "$invite_file" ]; then
        [ -f "$invite_file" ] && [ ! -L "$invite_file" ] || fail 'Invalid cached gateway invitation.'
        [ "${1:-}" = refresh ] || return 0
    fi
    request=$(prepare "$profile_id" "$profile_host_key")
    automatic_fields=
    api_route=
    if [ -n "$profile_identity_mode" ]; then
        automatic_fields=$(automatic_enrollment_fields)
        api_route=/automatic
    fi
    {
        printf '%s' "${request%?}"
        if [ -n "$gateway_hostname" ]; then printf ',"hostname":"%s"' "$gateway_hostname"; fi
        printf '%s%s}\n' "$gateway_https" "$automatic_fields"
    } > "$run_dir/request.json"
    mv -f -- "$run_dir/request.json" "$request_file"
    attempt=0
    while :; do
        status=$(gateway_api "$api_route" "$run_dir/invite" --data-binary "@$request_file") ||
            fail 'Gateway enrollment could not reach the portal. Correct the connection and rerun.'
        if [ "$status" != 503 ] || [ -z "$profile_identity_mode" ] || [ "$attempt" -ge 24 ]; then break; fi
        attempt=$((attempt + 1))
        printf '%s\n' 'Portal enrollment temporarily unavailable. Retrying with the same gateway key.' >&2
        sleep $((2 + attempt % 4))
    done
    if [ "$status" = 400 ] && [ -z "$profile_identity_mode" ] && [ -n "$gateway_hostname$gateway_https" ]; then
        printf '%s\n' "$request" > "$run_dir/request.json"
        mv -f -- "$run_dir/request.json" "$request_file"
        status=$(gateway_api '' "$run_dir/invite" --data-binary "@$request_file") ||
            fail 'Gateway enrollment could not reach the portal. Correct the connection and rerun.'
    fi
    case "$status" in
        200|201)
            if [ -n "$profile_identity_mode" ]; then
                read_invite < "$run_dir/invite"
                valid_id "$id" || fail 'The portal returned an invalid automatic gateway ID.'
                profile_id=$id
                key_paths "$profile_id"
                if ! ln -- "$automatic_identity" "$identity" 2>/dev/null; then
                    [ -f "$identity" ] && [ ! -L "$identity" ] && cmp -s -- "$automatic_identity" "$identity" ||
                        fail 'The assigned gateway identity already has another private key.'
                fi
                load_invite "$run_dir/invite"
                profile_secret=$(cat -- "$device_secret_file")
                profile_identity_mode=
                invite_file="$identity.invite"
                enrollment_json="{\"id\":\"$profile_id\"}"
                printf '%s\n' "$profile_id" > "$run_dir/assigned"
                [ ! -d "$assigned_file" ] || fail 'A directory blocks the saved gateway identity.'
                mv -f -- "$run_dir/assigned" "$assigned_file"
            fi
            load_invite "$run_dir/invite"
            [ "$id" = "$profile_id" ] || fail 'The portal returned an invitation for a different gateway.'
            mv -f -- "$run_dir/invite" "$invite_file"
            printf '%s\n' "Gateway $profile_id enrolled. Connecting its HTTPS and SSH tunnels."
            ;;
        401|403|410)
            if [ -n "$global_identity_mode" ] && [ -z "$profile_identity_mode" ] &&
                [ "${allow_global_reenrollment:-false}" = true ]; then
                reenroll_global
                return
            fi
            cat -- "$run_dir/invite" >&2
            fail "Gateway enrollment rejected (HTTP $status)."
            ;;
        *) cat -- "$run_dir/invite" >&2; fail "Gateway enrollment failed (HTTP $status)." ;;
    esac
}

reenroll_global() {
    printf '%s\n' 'Requesting gateway re-enrollment with the global enrollment credential.'
    assigned_identity=$identity
    profile_id=$automatic_profile_id
    key_paths "$profile_id"
    if [ ! -e "$identity" ] && [ ! -L "$identity" ] &&
        [ -f "$assigned_identity" ] && [ ! -L "$assigned_identity" ]; then
        ln -- "$assigned_identity" "$identity" || fail 'Could not restore the saved automatic gateway key.'
    fi
    invite_file="$identity.invite"
    profile_secret=$global_secret
    profile_identity_mode=$global_identity_mode
    enroll_gateway refresh
}

lease_status() {
    if [ -f "$run_dir/identity.json" ]; then
        IFS= read -r body < "$run_dir/identity.json" || return 1
        body=${body%?}
    else
        body=${enrollment_json%?}
        if [ -n "$gateway_hostname" ]; then body="$body,\"hostname\":\"$gateway_hostname\""; fi
        body="$body$gateway_https"
    fi
    public_ip_fields=
    public_ip_observations=
    if [ -f "$run_dir/public-ip.fields" ]; then
        {
            IFS= read -r public_ip_fields || return 1
            IFS= read -r public_ip_observations || true
        } < "$run_dir/public-ip.fields"
    fi
    body="$body,\"tunnelWebPort\":$tunnel_web_port"
    interface_ip=$(reported_interface_ip)
    interface_field=
    if [ -n "$interface_ip" ]; then interface_field=",\"interfaceIp\":\"$interface_ip\""; fi
    # Older portals can reject newer optional fields. Keep other telemetry in each fallback.
    last_report=unused
    for report in "$interface_field$public_ip_fields$public_ip_observations" "$interface_field$public_ip_fields" \
        "$interface_field" "$public_ip_fields" ''; do
        if [ "$report" = "$last_report" ]; then continue; fi
        status=$(gateway_api '/lease' /dev/null --data-binary "$body$report}") || return 1
        if [ "$status" != 400 ]; then printf '%s' "$status"; return 0; fi
        last_report=$report
    done
    gateway_api '/lease' /dev/null --data-binary "$enrollment_json"
}

apply_bootstrap_tags() (
    set +x
    request_file="$run_dir/bundle-tags.json"
    if ! printf '{"id":"%s","bundleSecret":"%s"}\n' "$profile_id" "$global_secret" > "$request_file"; then
        printf '%s\n' 'Could not prepare the bundle access tag request. Connecting with the saved gateway registration.' >&2
        return 0
    fi
    status=$(gateway_api '/automatic/access-tags' /dev/null --data-binary "@$request_file") || status=000
    rm -f -- "$request_file" || true
    case "$status" in
        204|404) ;;
        401) printf '%s\n' 'The portal rejected this bundle for access tag updates. Connecting with the saved gateway registration.' >&2 ;;
        *) printf '%s\n' 'Could not apply bundle access tags. Connecting with the saved gateway registration.' >&2 ;;
    esac
)

watch_lease() {
    sleep_pid=
    trap 'stop_child "$sleep_pid"; exit 0' HUP INT TERM
    missed=0
    while :; do
        sleep 15 &
        sleep_pid=$!
        wait "$sleep_pid"
        sleep_pid=
        status=$(lease_status) || status=000
        case "$status" in
            204) missed=0 ;;
            409)
                printf '%s\n' 'Gateway HTTPS port changed. Refreshing the tunnel invitation.' >&2
                : > "$run_dir/refresh-invite"
                signal_owned_child "$1" "$self_pid"
                return
                ;;
            401|403|410)
                printf '%s\n' 'Gateway enrollment revoked or rejected. Disconnecting.' >&2
                : > "$run_dir/revoked"
                signal_owned_child "$1" "$self_pid"
                return
                ;;
            *)
                missed=$((missed + 1))
                if [ "$missed" -ge 3 ]; then
                    printf '%s\n' 'Gateway lease could not be verified. Disconnecting until it is available.' >&2
                    : > "$run_dir/lease-unavailable"
                    signal_owned_child "$1" "$self_pid"
                    return
                fi
                ;;
        esac
    done
}

stop_enrolled_children() {
    stop_child "$lease_pid"
    stop_child "$connection_pid"
}

# One connector per enrollment profile. Running the bundle again replaces a connector that is still running
# (for example in another shell), instead of starting a second one that competes for the same tunnel ports.
take_over_connector() {
    pid_file="$1.pid"
    self_pid=
    read -r self_pid _ < /proc/self/stat 2>/dev/null || return 0
    if [ -f "$pid_file" ] && [ ! -L "$pid_file" ]; then
        IFS= read -r old_pid < "$pid_file" || old_pid=
        case "$old_pid" in ''|*[!0-9]*) old_pid= ;; esac
        if [ -n "$old_pid" ] && [ "$old_pid" != "$self_pid" ] && kill -0 "$old_pid" 2>/dev/null &&
            tr '\000' ' ' < "/proc/$old_pid/cmdline" 2>/dev/null | grep -q 'gateway-enrollment\.sh enroll'; then
            printf '%s\n' 'Replacing the gateway connector that is already running.' >&2
            kill "$old_pid" 2>/dev/null || true
            waited=0
            while kill -0 "$old_pid" 2>/dev/null; do
                [ "$waited" -lt 45 ] || fail 'The running gateway connector did not stop. Stop it, then run this again.'
                sleep 1
                waited=$((waited + 1))
            done
        fi
    fi
    [ ! -d "$pid_file" ] && [ ! -L "$pid_file" ] || fail 'A directory or link blocks the gateway connector lock file.'
    printf '%s\n' "$self_pid" > "$pid_file"
}

release_connector() {
    if [ -n "${self_pid:-}" ] && [ -f "${pid_file:-}" ]; then
        IFS= read -r recorded < "$pid_file" || recorded=
        [ "$recorded" != "$self_pid" ] || rm -f -- "$pid_file"
    fi
}

cleanup_enrollment() {
    release_connector
    stop_enrolled_children
    stop_public_ip_reporter
    stop_child "$identity_pid"
    if [ -n "$ssh_control_dir" ]; then
        rm -f -- "$ssh_control_socket"
        rmdir -- "$ssh_control_dir"
    fi
    rm -f -- "$run_dir/request.json" "$run_dir/bundle-tags.json" "$run_dir/invite" "$run_dir/revoked" "$run_dir/lease-unavailable" \
        "$run_dir/identity.pending" "$run_dir/identity.json" "$run_dir/public-ip.pending" "$run_dir/public-ip.fields" "$run_dir/public-ip-stop" \
        "$run_dir/refresh-invite" "$run_dir/assigned" "$run_dir/device.token"
    rmdir -- "$run_dir"
}

run_enrolled() (
    enrolled_once=false
    if [ "${1:-}" = --once ]; then
        enrolled_once=true
        shift
    fi
    [ "$#" -eq 1 ] || usage
    load_profile "$1"
    apply_bundle_tags=false
    if [ "${GATEWAY_APPLY_BOOTSTRAP_TAGS:-}" = 1 ] && [ -n "$global_identity_mode" ] && [ -z "$profile_identity_mode" ]; then
        apply_bundle_tags=true
    fi
    unset GATEWAY_APPLY_BOOTSTRAP_TAGS
    mkdir -p -- "$ssh_dir"
    run_dir=$(mktemp -d "$ssh_dir/.gateway-enroll.XXXXXXXX")
    connection_pid=
    lease_pid=
    identity_pid=
    public_ip_pid=
    ssh_control_dir=
    ssh_control_socket=
    trap cleanup_enrollment EXIT
    trap 'exit 143' HUP INT TERM
    take_over_connector "$1"
    if ! public_ip_lookup_enabled; then
        printf '%s\n' ',"publicIpv4":null,"publicIpv6":null' > "$run_dir/public-ip.fields"
    fi
    gateway_hostname=$(reported_hostname)
    gateway_https=$(https_identity_fields)
    allow_global_reenrollment=true
    if [ -n "$global_identity_mode" ] && [ -z "$profile_identity_mode" ] &&
        [ ! -e "$identity" ] && [ ! -L "$identity" ]; then
        reenroll_global
    else
        enroll_gateway
    fi

    while :; do
        load_invite "$invite_file"
        [ "$id" = "$profile_id" ] || fail 'The cached invitation belongs to another gateway.'
        tunnel_web_port=$(printf '%s\n' "$web_port" | awk '{ printf "%d", $0 }')
        status=$(lease_status) || status=000
        if [ "$allow_global_reenrollment" = true ] && [ -n "$global_identity_mode" ]; then
            case "$status" in
                401|403|410)
                    reenroll_global
                    load_invite "$invite_file"
                    tunnel_web_port=$(printf '%s\n' "$web_port" | awk '{ printf "%d", $0 }')
                    status=$(lease_status) || status=000
                    ;;
            esac
        fi
        if [ "$status" = 404 ] || [ "$status" = 409 ]; then
            gateway_https=$(https_identity_fields)
            enroll_gateway refresh
            load_invite "$invite_file"
            [ "$id" = "$profile_id" ] || fail 'The portal returned an invitation for a different gateway.'
            tunnel_web_port=$(printf '%s\n' "$web_port" | awk '{ printf "%d", $0 }')
            status=$(lease_status) || status=000
        fi
        case "$status" in
            204) allow_global_reenrollment=false ;;
            401|403|410) fail 'Gateway enrollment revoked or rejected.' ;;
            *)
                if "$enrolled_once"; then fail "Gateway lease unavailable (HTTP $status)."; fi
                sleep 5
                continue
                ;;
        esac
        if "$apply_bundle_tags"; then
            apply_bundle_tags=false
            apply_bootstrap_tags
        fi
        configure_invite "$invite_file"
        [ "$id" = "$profile_id" ] || fail 'The cached invitation belongs to another gateway.'
        if [ -z "$identity_pid" ]; then
            report_gateway_identity &
            identity_pid=$!
            start_public_ip_reporter
            if [ -n "$public_ip_pid" ]; then
                # The OpenSSH socket path must fit in a Unix-domain socket address.
                ssh_control_dir=$(mktemp -d /tmp/gateway-ssh.XXXXXXXX) || ssh_control_dir=
                if [ -n "$ssh_control_dir" ]; then ssh_control_socket=$ssh_control_dir/control; fi
            fi
        fi
        (
            exec 9>&-
            export GATEWAY_SSH_CONTROL_SOCKET="$ssh_control_socket"
            connect_transport --once
        ) &
        connection_pid=$!
        (
            exec 9>&-
            watch_lease "$connection_pid"
        ) &
        lease_pid=$!
        result=0
        if [ -n "$ssh_control_socket" ]; then
            if confirm_ssh_forwards; then
                printf 'refresh\n' >&9
            else
                result=255
                signal_owned_child "$connection_pid" "$self_pid"
            fi
        fi
        wait "$connection_pid" || result=$?
        connection_pid=
        stop_enrolled_children
        lease_pid=
        if [ -n "$ssh_control_socket" ]; then rm -f -- "$ssh_control_socket"; fi
        [ ! -f "$run_dir/revoked" ] || exit 2
        if [ -f "$run_dir/refresh-invite" ]; then
            rm -f -- "$run_dir/refresh-invite"
            continue
        fi
        if "$enrolled_once"; then
            [ ! -f "$run_dir/lease-unavailable" ] || exit 1
            exit "$result"
        fi
        rm -f -- "$run_dir/lease-unavailable"
        sleep 5
    done
)

unregister_gateway() {
    [ "$#" -eq 1 ] || usage
    load_profile "$1"
    status=$(gateway_api '/unregister' /dev/null --data-binary "$enrollment_json") ||
        fail 'Could not reach the portal to unregister this gateway.'
    case "$status" in
        204|410) printf '%s\n' "Gateway $profile_id is unregistered." ;;
        502|503) fail 'The portal could not complete relay key cleanup. Retry unregister to finish.' ;;
        *) fail "Gateway unregister failed (HTTP $status)." ;;
    esac
}

case "${1:-}" in
    prepare) shift; prepare "$@" ;;
    connect) shift; connect_gateway "$@" ;;
    enroll) shift; run_enrolled "$@" ;;
    unregister) shift; unregister_gateway "$@" ;;
    *) usage ;;
esac
