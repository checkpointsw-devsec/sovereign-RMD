'use strict';

const { timingSafeEqual } = require('node:crypto');
const { Client, utils } = require('ssh2');

const targetPattern = /^([a-zA-Z0-9_][a-zA-Z0-9_.-]*)@([a-zA-Z0-9][a-zA-Z0-9.-]*)$/;
const hostnameLabel = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const supportedHostKeys = /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) ([A-Za-z0-9+/]+={0,2})(?:[ \t][^\r\n]*)?$/;
const keyEntryPattern = /^restrict,port-forwarding,command="exit 1",permitlisten="127\.0\.0\.1:[0-9]{1,5}",permitlisten="127\.0\.0\.1:[0-9]{1,5}",permitopen="127\.0\.0\.1:[0-9]{1,5}" ssh-ed25519 ([A-Za-z0-9+/]{68}) gateway-access-[A-Za-z0-9-]{1,63}$/;
const windowsRunner = Buffer.from('& ([ScriptBlock]::Create([Console]::In.ReadToEnd())); exit $LASTEXITCODE', 'utf16le')
    .toString('base64');

function validateRelay(config) {
    const { target, platform, hostPublicKey, password, privateKey } = config || {};
    const parsedTarget = typeof target === 'string' && targetPattern.exec(target);
    if (!parsedTarget || parsedTarget[2].length > 253 ||
        !parsedTarget[2].split('.').every(part => hostnameLabel.test(part))) {
        throw new Error('Use an SSH relay target in user@hostname or user@IPv4 format.');
    }
    const operatingSystem = typeof platform === 'string' && platform.toLowerCase();
    if (operatingSystem !== 'windows' && operatingSystem !== 'linux') {
        throw new Error('Set the SSH relay platform to Windows or Linux.');
    }
    // Key sign-in (preferred) lets the relay disable password authentication for the tunnel account.
    if (privateKey !== undefined) {
        const parsedKey = typeof privateKey === 'string' && privateKey.length <= 8192 ? utils.parseKey(privateKey) : null;
        if (!parsedKey || parsedKey instanceof Error || !parsedKey.isPrivateKey()) {
            throw new Error('The portal relay sign-in key is invalid. Generate a new key in Enrollment settings.');
        }
    } else if (typeof password !== 'string' || password.length === 0 || Buffer.byteLength(password) > 4096 ||
        password.includes('\0')) {
        throw new Error('Set the SSH tunnel account password in the portal configuration.');
    }
    const hostKey = typeof hostPublicKey === 'string' && hostPublicKey.length <= 4096 &&
        supportedHostKeys.exec(hostPublicKey.trim());
    if (!hostKey) throw new Error('Provide the trusted SSH relay public host key.');
    const canonicalHostKey = hostKey[1] + ' ' + hostKey[2];
    const parsed = utils.parseKey(canonicalHostKey);
    if (parsed instanceof Error || parsed.type !== hostKey[1] ||
        parsed.getPublicSSH().toString('base64') !== hostKey[2]) {
        throw new Error('The SSH relay public host key could not be parsed.');
    }

    const relay = {
        platform: operatingSystem === 'windows' ? 'Windows' : 'Linux',
        target,
        username: parsedTarget[1],
        host: parsedTarget[2],
        hostPublicKey: canonicalHostKey
    };
    Object.defineProperties(relay, {
        password: { value: privateKey === undefined ? password : undefined },
        privateKey: { value: privateKey },
        pinnedKey: { value: parsed.getPublicSSH() },
        hostAlgorithms: { value: parsed.type === 'ssh-rsa' ? ['rsa-sha2-512', 'rsa-sha2-256'] : [parsed.type] }
    });
    return relay;
}

function windowsKeyScript(entryBase64, key, install) {
    return String.raw`
$ErrorActionPreference = 'Stop'
$entry = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('__ENTRY__'))
$install = __INSTALL__
$directory = Join-Path $env:USERPROFILE '.ssh'
New-Item -ItemType Directory -Force -Path $directory | Out-Null
$lockPath = Join-Path $directory '.gateway-enrollment.lock'
$lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::Write, [IO.FileShare]::None)
$temporary = $null
$conflict = $false
try {
    $file = Join-Path $directory 'authorized_keys'
    $lines = [Collections.Generic.List[string]]::new()
    $exists = Test-Path -LiteralPath $file
    $matched = $false
    if ($exists) {
        foreach ($line in [IO.File]::ReadAllLines($file)) {
            if ($line -ceq $entry) {
                $matched = $true
                if (!$install) { continue }
            } elseif ($line -notmatch '^\s*#' -and ($line -csplit '\s+') -ccontains '__KEY__') {
                $conflict = $true
            }
            $lines.Add($line)
        }
    }
    if ($install -and !$matched -and !$conflict) { $lines.Add($entry) }
    if (($install -and !$matched -and !$conflict) -or (!$install -and $matched)) {
        $temporary = Join-Path $directory ('.gateway-keys-' + [guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllLines($temporary, $lines.ToArray(), [Text.UTF8Encoding]::new($false))
        if ($exists) {
            [IO.File]::Replace($temporary, $file, [NullString]::Value)
        } else {
            [IO.File]::Move($temporary, $file)
        }
    }
} finally {
    if ($temporary -and (Test-Path -LiteralPath $temporary)) {
        Remove-Item -LiteralPath $temporary
    }
    $lock.Dispose()
}
if ($conflict) { exit 23 }
exit 0
`.replace('__ENTRY__', entryBase64).replace('__INSTALL__', install ? '$true' : '$false').replace('__KEY__', key);
}

function linuxKeyScript(entryBase64, key, install) {
    return String.raw`
set -eu
umask 077
entry=$(printf '%s' '__ENTRY__' | base64 -d)
install=__INSTALL__
directory=$HOME/.ssh
mkdir -p "$directory"
exec 9>"$directory/.gateway-enrollment.lock"
flock -x -w 5 9
file=$directory/authorized_keys
temporary=$(mktemp "$directory/.gateway-keys.XXXXXXXX")
trap 'rm -f -- "$temporary"' EXIT
trap 'exit 1' HUP INT TERM
matched=false
conflict=false
if [ -f "$file" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        if [ "$line" = "$entry" ]; then
            matched=true
            if ! "$install"; then continue; fi
        elif printf '%s\n' "$line" | awk -v key='__KEY__' 'NF && $1 !~ /^#/ { for (i = 1; i <= NF; i++) if ($i == key) found=1 } END { exit !found }'; then
            conflict=true
        fi
        printf '%s\n' "$line"
    done < "$file" > "$temporary"
fi
if "$install"; then
    if "$conflict"; then exit 23; fi
    if ! "$matched"; then
        printf '%s\n' "$entry" >> "$temporary"
        mv -f -- "$temporary" "$file"
    fi
elif "$matched"; then
    mv -f -- "$temporary" "$file"
fi
if "$conflict"; then exit 23; fi
`.replace('__ENTRY__', entryBase64).replace('__INSTALL__', String(install)).replace('__KEY__', key);
}

async function setRelayKey(relay, entry, install) {
    const validatedEntry = typeof entry === 'string' && keyEntryPattern.exec(entry);
    if (!validatedEntry || typeof install !== 'boolean') {
        throw new Error('Expected a restricted gateway SSH key entry and an install or remove operation.');
    }
    const key = validatedEntry[1];
    const encodedEntry = Buffer.from(entry, 'ascii').toString('base64');
    const onWindows = relay.platform === 'Windows';
    const command = onWindows ? 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + windowsRunner : 'sh -s';
    const script = onWindows ? windowsKeyScript(encodedEntry, key, install) : linuxKeyScript(encodedEntry, key, install);

    return new Promise((resolve, reject) => {
        const client = new Client();
        let finished = false;
        let verifiedHost = false;
        let authenticated = false;
        const timeout = setTimeout(() => finish('SSH relay key update timed out.'), 18000);

        function finish(message) {
            if (finished) return;
            finished = true;
            clearTimeout(timeout);
            client.destroy();
            if (message) reject(new Error(message));
            else resolve();
        }

        function disconnected() {
            if (!verifiedHost) return finish('Could not establish a connection with the pinned SSH relay host key.');
            if (!authenticated) return finish('SSH relay rejected the configured tunnel account credentials.');
            finish('The SSH relay disconnected during the key update. Retry the operation.');
        }

        client.on('error', disconnected);
        client.once('close', disconnected);
        client.once('ready', () => {
            authenticated = true;
            client.exec(command, (error, stream) => {
                if (error) return finish('The SSH relay refused the key update command for the tunnel account.');
                stream.on('error', disconnected);
                stream.resume();
                stream.stderr.resume();
                stream.once('close', code => {
                    if (code === 0) return finish();
                    if (code === 23) return finish('The relay has a different authorization for this gateway key.');
                    finish('The SSH relay could not update the tunnel account authorized_keys file.');
                });
                stream.end(script);
            });
        });

        try {
            client.connect({
                host: relay.host,
                port: 22,
                username: relay.username,
                ...(relay.privateKey ? { privateKey: relay.privateKey } : { password: relay.password }),
                readyTimeout: 8000,
                algorithms: { serverHostKey: relay.hostAlgorithms },
                hostVerifier: presentedKey => {
                    verifiedHost = presentedKey.length === relay.pinnedKey.length && timingSafeEqual(presentedKey, relay.pinnedKey);
                    return verifiedHost;
                }
            });
        } catch {
            disconnected();
        }
    });
}

module.exports = { validateRelay, setRelayKey };
