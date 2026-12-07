#!/bin/sh
set +x
set -eu
export LC_ALL=C
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    fail "Usage: sh $0 BUNDLE-enroll.sh [API_PORT] < token-file"
fi

filename=$1
port=${2:-8081}
stem=${filename%-enroll.sh}
case "$stem" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_-]*) fail 'Use a saved bundle name ending in -enroll.sh.' ;; esac
[ "$stem" != "$filename" ] && [ "${#stem}" -le 79 ] || fail 'Use a saved bundle name ending in -enroll.sh.'
case "$port" in ''|0*|*[!0-9]*) fail 'Use a valid local API port.' ;; esac
[ "${#port}" -le 5 ] && [ "$port" -le 65535 ] || fail 'Use a valid local API port.'
[ ! -e "./$filename" ] && [ ! -L "./$filename" ] || fail "File already exists: $filename"

token=
IFS= read -r token || [ -n "$token" ] || fail 'Supply a bundles API token on standard input.'
case "$token" in gwa_*) ;; *) fail 'Supply a bundles API token on standard input.' ;; esac
secret=${token#gwa_}
case "$secret" in *[!0-9a-f]*) fail 'Supply a valid bundles API token.' ;; esac
[ "${#secret}" -eq 64 ] || fail 'Supply a valid bundles API token.'
unset secret

# Keep the bearer out of process arguments and send it only to the loopback API.
response=$(printf 'header = "Authorization: Bearer %s"\n' "$token" |
    curl -q --config - --noproxy '*' --proto '=http' --fail --silent --show-error \
        --max-time 30 --max-filesize 1048576 --header "Host: localhost:$port" \
        "http://127.0.0.1:$port/api/enrollment/bundles/$filename")
unset token
encoded=$(printf '%s' "$response" | jq -er --arg name "$filename" \
    'select(.filename == $name and .encoding == "base64") | .content | strings | select(length > 0)') ||
    fail 'The portal returned an invalid bundle response.'

temporary=$(mktemp './.gateway-bundle.XXXXXXXX')
trap 'rm -f -- "$temporary"' EXIT
trap 'exit 1' HUP INT TERM
printf '%s' "$encoded" | base64 -d > "$temporary"
# Publish the completed file without overwriting an existing path.
ln -T -- "$temporary" "./$filename"
printf 'Saved %s\n' "$filename"
