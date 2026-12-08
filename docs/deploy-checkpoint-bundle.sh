#!/usr/bin/env bash
set +x
set -euo pipefail
export LC_ALL=C
umask 077

usage() {
    cat <<'HELP'
Usage: deploy-checkpoint-bundle.sh --portal HTTPS_ORIGIN --bundle FILE-enroll.sh --target GATEWAY [options]

Run from Expert mode on the Check Point Management Server. Give the name or UID
of one managed Gaia gateway with established SIC. The script deploys the saved
global or individual bundle, starts the connector as Gaia admin, and saves the
GatewayAccessTunnel system-startup job through Gaia Clish.

  --portal-user USER           Portal administrator username (default admin)
  --portal-cookies FILE        Use a completed portal admin sign-in cookie jar
                               instead of prompting for password and MFA
  --portal-ca FILE             Trust this CA for the portal HTTPS connection
  --management-session FILE    Reuse a mgmt_cli login JSON response
  --management-url URL         Management HTTPS origin or /web_api base URL
                               (default: url from the Management session)
  --management-ca FILE         Trust this CA for Management API HTTPS
  --domain NAME                Domain for local mgmt_cli -r true login
  --help                       Show usage

Without --management-session, use an Expert session authorized for local root
API login. Both HTTPS connections verify the server certificate. The gateway
needs OpenSSL, Gaia Clish, and the normal Gateway Access connector tools.
HELP
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

portal= bundle= target= portal_user=admin portal_cookies= portal_ca=
management_session= management_url= management_ca= domain=
while (( $# )); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --portal|--bundle|--target|--portal-user|--portal-cookies|--portal-ca|--management-session|--management-url|--management-ca|--domain)
            [[ -n ${2:-} ]] || fail "Missing value for $1."
            case "$1" in
                --portal) portal=$2 ;;
                --bundle) bundle=$2 ;;
                --target) target=$2 ;;
                --portal-user) portal_user=$2 ;;
                --portal-cookies) portal_cookies=$2 ;;
                --portal-ca) portal_ca=$2 ;;
                --management-session) management_session=$2 ;;
                --management-url) management_url=$2 ;;
                --management-ca) management_ca=$2 ;;
                --domain) domain=$2 ;;
            esac
            shift 2 ;;
        *) fail "Unknown option $1. Run with --help." ;;
    esac
done

https_origin='^https://([A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(:[0-9]{1,5})?$'
portal=${portal%/}
[[ $portal =~ $https_origin ]] || fail 'Use the exact HTTPS portal origin with --portal.'
[[ $bundle =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,78}-enroll\.sh$ ]] || fail 'Use the saved bundle filename with --bundle.'
[[ -n $target ]] || fail 'Use --target with the Management object name or UID of one gateway.'
[[ -z $management_session || -z $domain ]] || fail 'Use --domain only when opening a local Management session.'
for file in "$portal_cookies" "$portal_ca" "$management_session" "$management_ca"; do
    [[ -z $file || ( -f $file && -r $file ) ]] || fail "File is not readable: $file"
done

http_client=$(command -v curl || command -v curl_cli) || fail 'Install curl or use Gaia curl_cli.'
jq=$(command -v jq || true)
if [[ -z $jq && -n ${CPDIR:-} && -x $CPDIR/jq/jq ]]; then jq=$CPDIR/jq/jq; fi
[[ -n $jq ]] || fail 'jq is required on the Management Server.'
for tool in openssl base64 sha256sum split; do
    command -v "$tool" >/dev/null || fail "$tool is required on the Management Server."
done

work=$(mktemp -d "${TMPDIR:-/tmp}/gateway-bundle-deploy.XXXXXXXX")
own_management_session=false
portal_tls=()
management_tls=()
if [[ -n $portal_ca ]]; then portal_tls=(--cacert "$portal_ca"); fi
if [[ -n $management_ca ]]; then management_tls=(--cacert "$management_ca"); fi

management_request() {
    "$http_client" -q -fsS --proto '=https' --connect-timeout 10 --max-time 40 \
        "${management_tls[@]}" --config "$work/management.curl" --data-binary "@$2" \
        --output "$3" "$management_api/$1"
}

cleanup() {
    if "$own_management_session" && [[ -f $work/management.curl ]]; then
        printf '{}\n' > "$work/logout.json"
        management_request logout "$work/logout.json" /dev/null 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

portal_request() {
    "$http_client" -q -fsS --proto '=https' --connect-timeout 10 --max-time 40 \
        "${portal_tls[@]}" --header "Origin: $portal" "$@"
}

if [[ -z $portal_cookies ]]; then
    portal_cookies=$work/portal.cookies
    read -rs -p "Portal password for $portal_user: " portal_password </dev/tty || fail 'Use --portal-cookies for a noninteractive download.'
    printf '\n' >&2
    if ! login_status=$(printf '%s' "$portal_password" | portal_request --cookie-jar "$portal_cookies" \
            --data-urlencode "username=$portal_user" --data-urlencode 'password@-' \
            --output /dev/null --write-out '%{http_code}' "$portal/login"); then
        fail 'Portal administrator sign-in failed.'
    fi
    unset portal_password
    if [[ $login_status == 200 ]] && awk '$6 ~ /^(__Host-)?portal_login$/ { found=1 } END { exit !found }' "$portal_cookies"; then
        read -rs -p 'Portal two-step verification code: ' portal_code </dev/tty || fail 'Two-step verification is required.'
        printf '\n' >&2
        login_status=$(printf '%s' "$portal_code" | portal_request --cookie "$portal_cookies" --cookie-jar "$portal_cookies" \
            --data-urlencode 'code@-' --output /dev/null --write-out '%{http_code}' "$portal/login/mfa") || fail 'Portal two-step verification failed.'
        unset portal_code
    fi
    [[ $login_status == 303 ]] || fail 'Portal administrator sign-in did not complete.'
fi

download_status=$(portal_request --max-filesize 524288 --cookie "$portal_cookies" --data 'action=download&location=data' \
    --data-urlencode "filename=$bundle" --output "$work/bundle.sh" --write-out '%{http_code} %{content_type}' "$portal/enrollment-bundles") ||
    fail 'Bundle download failed. Check the portal, administrator session and saved filename.'
[[ $download_status == '200 application/octet-stream' ]] ||
    fail 'The portal did not return a bundle. Check that the administrator sign-in and two-step setup are complete.'
IFS= read -r first_line < "$work/bundle.sh" || fail 'The downloaded bundle is empty.'
[[ $first_line == '#!/bin/sh' ]] || fail 'The download is not a Gateway Access shell bundle.'
bundle_id=$(sed -n "s/^bootstrap_id='\([A-Za-z0-9-]*\)'$/\1/p" "$work/bundle.sh")
[[ $bundle_id =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || fail 'The bundle has an invalid gateway ID.'
bundle_mode=individual
if grep -q '^bootstrap_identity_mode=' "$work/bundle.sh"; then
    [[ $bundle_id == automatic ]] || fail 'The reusable bundle has an invalid bootstrap ID.'
    bundle_mode=automatic
fi

if [[ -z $management_session ]]; then
    command -v mgmt_cli >/dev/null || fail 'Run on the Management Server or supply --management-session.'
    management_session=$work/management.json
    login_args=()
    if [[ -n $domain ]]; then login_args=(domain "$domain"); fi
    mgmt_cli -r true login --format json "${login_args[@]}" > "$management_session" ||
        fail 'Local Management API login failed. Supply a session with --management-session.'
    own_management_session=true
fi

if [[ -z $management_url ]]; then
    management_url=$("$jq" -er '.url | strings | select(length > 0)' "$management_session") ||
        fail 'Supply the Management HTTPS address with --management-url.'
fi
management_origin=${management_url%/}
management_origin=${management_origin%/web_api}
[[ $management_origin =~ $https_origin ]] || fail 'Use an HTTPS Management origin or /web_api URL.'
management_api=$management_origin/web_api
management_sid=$("$jq" -er '.sid | strings | select(length > 0)' "$management_session") || fail 'Invalid Management login JSON.'
[[ $management_sid =~ ^[A-Za-z0-9._+/=-]+$ ]] || fail 'Unexpected Management session ID format.'
printf 'header = "Content-Type: application/json"\nheader = "X-chkp-sid: %s"\n' "$management_sid" > "$work/management.curl"
unset management_sid

run_script() {
    local name=$1 script=$2 marker=$3 task_id deadline response
    [[ $(wc -c < "$script") -le 6400 ]] || fail 'The generated Run Script request is too large.'
    "$jq" -n --arg name "$name" --arg target "$target" --rawfile script "$script" \
        '{"script-name": $name, script: $script, targets: [$target]}' > "$work/request.json"
    management_request run-script "$work/request.json" "$work/run.json" || fail "Management rejected the Run Script request for $target."
    task_id=$("$jq" -er '
        .["task-id"] // ( .tasks[0] | if type == "object" then .["task-id"] else . end )
        | strings | select(length > 0)' "$work/run.json") || fail 'Management returned no Run Script task ID.'
    printf '%s: task %s\n' "$name" "$task_id"
    "$jq" -n --arg id "$task_id" '{"task-id": $id, "details-level": "full"}' > "$work/task-request.json"
    deadline=$((SECONDS + 240))
    while (( SECONDS < deadline )); do
        management_request show-task "$work/task-request.json" "$work/task.json" || fail "Could not query Management task $task_id."
        if "$jq" -e '.tasks | type == "array" and length > 0 and all(.[]; .status == "succeeded" or .status == "succeeded with warnings")' \
                "$work/task.json" >/dev/null; then
            break
        fi
        if ! "$jq" -e '.tasks | type == "array" and any(.[]; .status == "in progress")' "$work/task.json" >/dev/null; then
            fail "Run Script failed on $target. Check Management task $task_id."
        fi
        sleep 2
    done
    (( SECONDS < deadline )) || fail "Timed out waiting for Management task $task_id."
    "$jq" -r '.tasks[] | .. | objects | .responseMessage? | strings' "$work/task.json" > "$work/responses"
    : > "$work/gateway-output"
    while IFS= read -r response; do
        printf '%s' "$response" | base64 -d >> "$work/gateway-output" || fail "Invalid output from Management task $task_id."
        printf '\n' >> "$work/gateway-output"
    done < "$work/responses"
    grep -q "^$marker" "$work/gateway-output" || fail "The gateway did not report completion. Check Management task $task_id."
}

# The script body can be retained in Management task records. Send the bundle
# encrypted to a temporary key generated by this exact SIC-managed target.
cat > "$work/key-stage.sh" <<'REMOTE'
#!/bin/sh
set -eu
umask 077
[ "$(id -u)" = 0 ] || { echo 'Run Script must run as root on Gaia.' >&2; exit 1; }
for tool in openssl base64 clish flock install stat setsid nohup ssh ssh-keygen sha256sum; do
    command -v "$tool" >/dev/null || { echo "Missing gateway tool: $tool" >&2; exit 1; }
done
command -v curl >/dev/null || command -v curl_cli >/dev/null || { echo 'Missing gateway curl client.' >&2; exit 1; }
key_stage=$(mktemp -d /tmp/gateway-access-deploy.XXXXXXXX)
trap 'rm -rf -- "$key_stage"' EXIT
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Gateway Access delivery' \
    -keyout "$key_stage/key.pem" -out "$key_stage/cert.pem" >/dev/null 2>&1
printf 'GATEWAY_ACCESS_STAGE=%s\nGATEWAY_ACCESS_CERT=' "$key_stage"
base64 < "$key_stage/cert.pem" | tr -d '\r\n'
printf '\n'
trap - EXIT
REMOTE

run_script 'Generate Gateway Access delivery key' "$work/key-stage.sh" 'GATEWAY_ACCESS_CERT='
key_stage=$(sed -n 's/^GATEWAY_ACCESS_STAGE=//p' "$work/gateway-output")
[[ $key_stage =~ ^/tmp/gateway-access-deploy\.[A-Za-z0-9]+$ ]] || fail 'The gateway returned an invalid staging location.'
sed -n 's/^GATEWAY_ACCESS_CERT=//p' "$work/gateway-output" | base64 -d > "$work/recipient.pem" || fail 'Invalid gateway delivery certificate.'
openssl x509 -in "$work/recipient.pem" -noout >/dev/null || fail 'Missing gateway delivery certificate.'
openssl cms -encrypt -binary -outform DER -aes-256-cbc -in "$work/bundle.sh" \
    -out "$work/bundle.cms" "$work/recipient.pem" || fail 'Could not encrypt the bundle for the gateway.'
bundle_digest=$(sha256sum "$work/bundle.sh")
bundle_digest=${bundle_digest%% *}

# Keep each Run Script body below the default Check Point one-time script limit.
base64 < "$work/bundle.cms" | split -l 76 -d -a 3 - "$work/part."
for part in "$work"/part.[0-9][0-9][0-9]; do
    part_number=${part##*.}
    {
        printf '#!/bin/sh\nset -eu\numask 077\nkey_stage=%s\npart=%s\n' "$key_stage" "$part_number"
        cat <<'REMOTE'
[ -d "$key_stage" ] && [ ! -L "$key_stage" ] && [ -f "$key_stage/key.pem" ]
cat > "$key_stage/part.$part" <<'GATEWAY_ACCESS_ENVELOPE'
REMOTE
        cat "$part"
        printf 'GATEWAY_ACCESS_ENVELOPE\nprintf "GATEWAY_ACCESS_PART=%%s\\n" "$part"\n'
    } > "$work/transfer.sh"
    run_script "Transfer Gateway Access bundle part $part_number" "$work/transfer.sh" "GATEWAY_ACCESS_PART=$part_number"
done

{
    printf '#!/bin/sh\nset -eu\numask 077\nkey_stage=%s\nbundle_id=%s\nbundle_mode=%s\nbundle_digest=%s\n' \
        "$key_stage" "$bundle_id" "$bundle_mode" "$bundle_digest"
    cat <<'REMOTE'
fail() { printf '%s\n' "$*" >&2; exit 1; }
export LC_ALL=C
bootstrap=
launcher_tmp=
cleanup() {
    [ -z "$bootstrap" ] || rm -f -- "$bootstrap"
    [ -z "$launcher_tmp" ] || rm -f -- "$launcher_tmp"
    rm -rf -- "$key_stage"
}
[ -d "$key_stage" ] && [ ! -L "$key_stage" ] && [ -f "$key_stage/key.pem" ] || fail 'Gateway delivery key is unavailable.'
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
cat "$key_stage"/part.[0-9][0-9][0-9] > "$key_stage/bundle.b64"
base64 -d "$key_stage/bundle.b64" > "$key_stage/bundle.cms"
openssl cms -decrypt -binary -inform DER -in "$key_stage/bundle.cms" -inkey "$key_stage/key.pem" \
    -recip "$key_stage/cert.pem" -out "$key_stage/bundle.sh" || fail 'Could not decrypt the gateway bundle.'
printf '%s  %s\n' "$bundle_digest" "$key_stage/bundle.sh" | sha256sum -c >/dev/null || fail 'Gateway bundle checksum mismatch.'
rm -f -- "$key_stage/key.pem" "$key_stage/cert.pem" "$key_stage/bundle.cms" \
    "$key_stage/bundle.b64" "$key_stage"/part.[0-9][0-9][0-9]

admin_home=$(awk -F: '$1 == "admin" { print $6; exit }' /etc/passwd)
case "$admin_home" in /*) ;; *) fail 'Could not find the Gaia admin home directory.' ;; esac
case "$admin_home" in *[!A-Za-z0-9._/-]*) fail 'Unsupported characters in the Gaia admin home directory.' ;; esac
[ -d "$admin_home" ] || fail 'The Gaia admin home directory is missing.'
admin_uid=$(id -u admin)
admin_gid=$(id -g admin)
state_dir="$admin_home/.gateway-access"
[ ! -L "$state_dir" ] || fail 'The Gateway Access directory is a symbolic link.'
if [ ! -d "$state_dir" ]; then install -d -m 700 -o "$admin_uid" -g "$admin_gid" "$state_dir"; fi
[ "$(stat -c %u "$state_dir")" = "$admin_uid" ] || fail 'The Gateway Access directory must belong to Gaia admin.'
chmod 700 -- "$state_dir"
lock="$state_dir/.checkpoint-deploy.lock"
[ ! -L "$lock" ] || fail 'The deployment lock is a symbolic link.'
exec 8>> "$lock"
flock -n 8 || fail 'Another deployment is already running on the gateway.'

job=GatewayAccessTunnel
launcher="$state_dir/start-connector.sh"
scheduled_command="/bin/bash $launcher"
profile="$state_dir/$bundle_id/enrollment.profile"
matches_job_command() {
    sed -E 's/^[[:space:]]*([Cc]ommand[[:space:]:]+)?//; s/[[:space:]]+$//; s/^"(.*)"$/\1/' |
        grep -Fxq "$scheduled_command"
}
jobs=$(clish -c 'show cron jobs') || fail 'Could not list Gaia scheduled jobs.'
if printf '%s\n' "$jobs" | tr '[:space:]' '\n' | grep -Fxq "$job"; then
    existing_job=$(clish -c "show cron job $job command") || fail 'Could not read the Gaia startup job.'
    printf '%s\n' "$existing_job" | matches_job_command ||
        fail "Gaia already has a $job job with a different command."
    if [ -f "$launcher" ] && ! grep -Fq "\"$profile\"" "$launcher"; then
        fail 'The Gaia startup job is configured for a different Gateway Access profile.'
    fi
    printf 'set cron job %s recurrence system-startup\n' "$job" > "$key_stage/job.clish"
else
    printf 'add cron job %s command "%s" recurrence system-startup\n' "$job" "$scheduled_command" > "$key_stage/job.clish"
fi

assigned_file="$admin_home/.ssh/gateway-access-automatic.assigned"
gateway_id() {
    if [ "$bundle_mode" = automatic ]; then
        [ -f "$assigned_file" ] || return 1
        IFS= read -r registered_id < "$assigned_file" || return 1
    else
        registered_id=$bundle_id
    fi
    case "$registered_id" in ''|*[!A-Za-z0-9-]*) return 1 ;; esac
    printf '%s\n' "$registered_id"
}

pin_stamp() {
    registered_id=$(gateway_id) || return 1
    stat -c '%d:%i' "$admin_home/.ssh/gateway-access-$registered_id.known_hosts" 2>/dev/null
}

before_profile=$(stat -c '%d:%i' "$profile" 2>/dev/null || true)
before_pin=$(pin_stamp || true)
bootstrap=$(mktemp "$state_dir/.deploy-bundle.XXXXXXXX")
install -m 600 -o "$admin_uid" -g "$admin_gid" "$key_stage/bundle.sh" "$bootstrap"
rm -f -- "$key_stage/bundle.sh"
log=$(mktemp "$state_dir/connector-deploy.XXXXXXXX.log")
chown "$admin_uid:$admin_gid" "$log"
if [ "$(id -u)" = "$admin_uid" ]; then
    nohup setsid -w env HOME="$admin_home" /bin/sh "$bootstrap" 8>&- </dev/null >"$log" 2>&1 &
else
    nohup setsid -w su -s /bin/sh -c "exec env HOME='$admin_home' /bin/sh '$bootstrap'" admin 8>&- </dev/null >"$log" 2>&1 &
fi
connector=$!

# The bootstrap atomically installs the profile. The enrolled connector
# refreshes the relay host pin after receiving a successful portal lease.
waited=0
while :; do
    kill -0 "$connector" 2>/dev/null || fail "The connector exited during deployment. Gateway log: $log"
    current_profile=$(stat -c '%d:%i' "$profile" 2>/dev/null || true)
    current_pin=$(pin_stamp || true)
    if [ -n "$current_profile" ] && [ "$current_profile" != "$before_profile" ] &&
       [ -n "$current_pin" ] && [ "$current_pin" != "$before_pin" ]; then
        break
    fi
    [ "$waited" -lt 100 ] || fail "Timed out waiting for a successful gateway lease. Gateway log: $log"
    waited=$((waited + 1))
    sleep 1
done

launcher_tmp=$(mktemp "$state_dir/.start-connector.XXXXXXXX")
{
    printf '#!/bin/bash\nexport HOME="%s"\n' "$admin_home"
    printf '%s\n' 'if [ -r /etc/profile.d/CP.sh ]; then . /etc/profile.d/CP.sh; fi' 'set -eu' 'umask 077'
    printf 'exec /bin/sh "%s/%s/gateway-enrollment.sh" enroll "%s"\n' "$state_dir" "$bundle_id" "$profile"
} > "$launcher_tmp"
chown "$admin_uid:$admin_gid" "$launcher_tmp"
chmod 700 -- "$launcher_tmp"
mv -f -- "$launcher_tmp" "$launcher"
launcher_tmp=

clish -f "$key_stage/job.clish" -s || fail 'Could not save the Gaia startup job.'
configured=$(clish -c "show cron job $job command") || fail 'Could not verify the Gaia startup job.'
printf '%s\n' "$configured" | matches_job_command || fail 'The Gaia startup job command did not match.'
recurrence=$(clish -c "show cron job $job recurrence") || fail 'Could not verify the Gaia startup job recurrence.'
case "$recurrence" in *system-startup*) ;; *) fail 'The Gaia startup job recurrence did not match.' ;; esac
printf 'GATEWAY_ACCESS_DEPLOYED=%s\n' "$(gateway_id)"
printf 'GATEWAY_ACCESS_LOG=%s\n' "$log"
REMOTE
} > "$work/deploy.sh"

run_script 'Deploy Gateway Access' "$work/deploy.sh" 'GATEWAY_ACCESS_DEPLOYED='
gateway_id=$(sed -n 's/^GATEWAY_ACCESS_DEPLOYED=//p' "$work/gateway-output")
gateway_log=$(sed -n 's/^GATEWAY_ACCESS_LOG=//p' "$work/gateway-output")
[[ $gateway_id =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || fail 'The gateway returned an invalid deployment result.'
printf 'Gateway %s enrolled as %s. Startup job GatewayAccessTunnel saved.\n' "$target" "$gateway_id"
if [[ -n $gateway_log ]]; then printf 'Gateway connector log: %s\n' "$gateway_log"; fi
