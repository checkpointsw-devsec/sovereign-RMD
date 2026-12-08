'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { test } = require('node:test');
const { Client, utils } = require('ssh2');
const { openDatabase } = require('../lib/portal-database');
const { automaticSettings, saveAutomaticSettings, automaticIdentity, reserveAutomaticGateway } = require('../lib/automatic-enrollment');
const { createEnrollmentConfig, startEnrollmentServer } = require('../lib/enrollment');
const { profileSettings } = require('../lib/enrollment-database');
const { prepareEnrollmentBundle } = require('../lib/enrollment-bundle');
const { GatewayRegistry } = require('../lib/gateway-registry');
const { readBody } = require('../lib/http-safety');
const { validateRelay, setRelayKey } = require('../lib/relay-keys');

const cert = require.resolve('ssh2/test/fixtures/https_cert.pem');
const key = require.resolve('ssh2/test/fixtures/https_key.pem');
const hash = value => createHash('sha256').update(value).digest('hex');
const automaticOptions = {
    enabled: true, identityMode: 'interface-mac', interfaceName: 'Mgmt',
    portStart: 20000, portEnd: 60000, webHost: 'localhost', webPort: 443
};
const shell = process.platform === 'win32' ? 'C:\\Program Files\\Git\\bin\\bash.exe' : '/bin/sh';
const shellAvailable = fs.existsSync(shell);

function generatePublicKey() {
    // ssh2's fixture generator incorrectly strips leading zero bytes from Ed25519 keys.
    const { publicKey } = generateKeyPairSync('ed25519');
    const bytes = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
    const header = Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.from([0, 0, 0, 32])]);
    return 'ssh-ed25519 ' + Buffer.concat([header, bytes]).toString('base64');
}

function database(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'automatic-enrollment-test-'));
    const store = openDatabase(directory);
    t.after(() => {
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    saveAutomaticSettings(store.db, automaticOptions);
    return store;
}

function device(seed, extra = {}) {
    return {
        id: 'automatic', tunnelPublicKey: generatePublicKey(),
        // Every device has its own SSH host key; a shared fingerprint would mark them as the same device.
        sshFingerprint: 'SHA256:' + createHash('sha256').update('host-' + seed).digest('base64').replace(/=+$/, ''),
        deviceSecret: hash(seed),
        identityMode: 'interface-mac', interfaceName: 'Mgmt', identityValue: '00:1C:7F:CB:F4:60', ...extra
    };
}

test('relay key updates accept uppercase automatic gateway IDs while rejecting injected authorizations', async t => {
    const hostKey = { public: generatePublicKey() };
    const publicKey = generatePublicKey();
    const entry = 'restrict,port-forwarding,command="exit 1",permitlisten="127.0.0.1:20001",' +
        'permitlisten="127.0.0.1:20002",permitopen="127.0.0.1:18444" ' + publicKey + ' gateway-access-gw7FCBF460';
    const entries = [entry, entry.replace('gw7FCBF460', 'lab')];
    const scripts = [];
    t.mock.method(Client.prototype, 'connect', function(options) {
        assert.equal(options.hostVerifier(utils.parseKey(hostKey.public).getPublicSSH()), true);
        queueMicrotask(() => this.emit('ready'));
        return this;
    });
    t.mock.method(Client.prototype, 'destroy', function() { return this; });
    t.mock.method(Client.prototype, 'exec', function(command, callback) {
        const stream = new PassThrough({ autoDestroy: false });
        stream.stderr = new PassThrough();
        let script = '';
        stream.on('data', chunk => { script += chunk; });
        stream.once('finish', () => {
            scripts.push({ command, script });
            stream.stderr.end();
            stream.emit('close', 0);
        });
        callback(null, stream);
    });
    for (const platform of ['Windows', 'Linux']) {
        const relay = validateRelay({
            platform, target: 'tunnel@localhost', password: 'test-password', hostPublicKey: hostKey.public
        });
        for (const validEntry of entries) {
            await setRelayKey(relay, validEntry, true);
            await setRelayKey(relay, validEntry, false);
        }
        await assert.rejects(setRelayKey(relay, entry + '\nextra authorization', true), /Expected a restricted gateway SSH key entry/);
    }
    assert.equal(scripts.length, 8);
    for (const { script } of scripts) assert.ok(entries.some(value => script.includes(Buffer.from(value, 'ascii').toString('base64'))));
    assert.match(scripts[0].command, /^powershell\.exe /);
    assert.equal(scripts[4].command, 'sh -s');
});

test('automatic identities validate their source and match the requested MAC and IPv4 formats', t => {
    const store = database(t);
    const settings = automaticSettings(store.db);
    const input = device('identity');
    assert.equal(automaticIdentity(settings, input), 'gw7fcbf460');
    assert.equal(automaticIdentity({ ...settings, identity_mode: 'interface-ipv4' },
        { ...input, identityMode: 'interface-ipv4', identityValue: '192.168.10.82' }), 'gw192-168-10-82');
    assert.equal(automaticIdentity({ ...settings, identity_mode: 'public-ipv4' },
        { ...input, identityMode: 'public-ipv4', identityValue: '8.8.8.8' }), 'gw8-8-8-8');
    for (const identityValue of ['', '00:00:00:00:00:00', 'FF:FF:FF:FF:FF:FF', 'garbage']) {
        assert.throws(() => automaticIdentity(settings, { ...input, identityValue }), { status: 400 });
    }
    assert.throws(() => automaticIdentity(settings, { ...input, interfaceName: 'eth1' }), { status: 409 });
    assert.throws(() => saveAutomaticSettings(store.db, { ...automaticOptions, interfaceName: '-a' }), { status: 400 });
    assert.equal(automaticSettings(store.db).interface_name, 'Mgmt');
});

test('automatic registration persists unique IDs, separate device credentials and nonconflicting ports', t => {
    const store = database(t);
    const first = device('first');
    const second = device('second');
    const setPackage = store.db.prepare('UPDATE automatic_enrollment SET token_hash = ?, access_tags = ? WHERE id = 1');
    setPackage.run(hash('global-first'), JSON.stringify(['Branch A', 'Production']));
    const profile = reserveAutomaticGateway(store.db, first, [18444, 20000, 20001]);
    assert.deepEqual(profileSettings(profile).accessTags, ['Branch A', 'Production']);
    assert.equal(profile.id, 'gw7fcbf460');
    assert.equal(profile.name, profile.id);
    assert.equal(profile.browser_port, 20002);
    setPackage.run(hash('global-second'), JSON.stringify(['Branch B']));
    const collision = reserveAutomaticGateway(store.db, second, [18444, 20000, 20001]);
    assert.deepEqual(profileSettings(collision).accessTags, ['Branch B']);
    assert.match(collision.id, /^gw7fcbf460-[a-f0-9]{8}$/);
    assert.equal(new Set([profile, collision].flatMap(row => [row.browser_port, row.web_tunnel_port, row.ssh_tunnel_port])).size, 6);
    assert.notEqual(profile.token_hash, collision.token_hash);
    assert.deepEqual(reserveAutomaticGateway(store.db, { ...first, identityValue: '00:1C:7F:CB:F4:61' }, [18444]), profile);
    const otherConnection = openDatabase(store.directory);
    try {
        assert.deepEqual(reserveAutomaticGateway(otherConnection.db, second, [18444]), collision);
    } finally { otherConnection.db.close(); }
    assert.throws(() => reserveAutomaticGateway(store.db, { ...first, deviceSecret: hash('impostor') }, [18444]), { status: 409 });
    const registry = new GatewayRegistry(store.db);
    registry.add({
        id: profile.id, name: profile.name, webHost: 'localhost', webPort: 443,
        browserPort: profile.browser_port, webTunnelPort: profile.web_tunnel_port, sshTunnelPort: profile.ssh_tunnel_port,
        sshFingerprint: first.sshFingerprint, tunnelPublicKey: first.tunnelPublicKey, revoked: true
    });
    assert.throws(() => reserveAutomaticGateway(store.db, first, [18444]), { status: 410 });
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count, 2);
});

test('a device that lost its key must prove its identity and wait for the old registration to go offline', t => {
    const store = database(t);
    const original = device('lost-key');
    const profile = reserveAutomaticGateway(store.db, original, [18444]);
    new GatewayRegistry(store.db).add({
        id: profile.id, name: profile.name, webHost: 'localhost', webPort: 443,
        browserPort: profile.browser_port, webTunnelPort: profile.web_tunnel_port, sshTunnelPort: profile.ssh_tunnel_port,
        sshFingerprint: original.sshFingerprint, tunnelPublicKey: original.tunnelPublicKey
    });
    // New tunnel key and device credential, same interface identity and SSH host key.
    const newKey = generatePublicKey();
    const recreated = { ...original, tunnelPublicKey: newKey, deviceSecret: hash('lost-key-new') };
    const authenticated = { ...recreated, previousDeviceSecret: original.deviceSecret };
    const profiles = () => store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count;
    assert.throws(() => reserveAutomaticGateway(store.db, recreated, [18444], { canReplace: () => true }), { status: 403 });
    assert.throws(() => reserveAutomaticGateway(store.db, { ...recreated, previousDeviceSecret: hash('wrong') },
        [18444], { canReplace: () => true }), { status: 403 });
    assert.equal(store.db.prepare('SELECT token_hash FROM enrollment_profiles WHERE id = ?').get(profile.id).token_hash,
        profile.token_hash);
    assert.throws(() => reserveAutomaticGateway(store.db, authenticated, [18444], { canReplace: () => false }), { status: 409 });
    assert.throws(() => reserveAutomaticGateway(store.db, authenticated, [18444]), { status: 409 });
    assert.equal(profiles(), 1);
    const checked = [];
    const replaced = reserveAutomaticGateway(store.db, authenticated, [18444], { canReplace: id => checked.push(id) > 0 });
    assert.deepEqual(checked, [profile.id]);
    assert.equal(replaced.id, profile.id);
    assert.equal(replaced.browser_port, profile.browser_port);
    assert.equal(replaced.token_hash, hash(recreated.deviceSecret));
    assert.equal(profiles(), 1);
    assert.deepEqual(store.db.prepare('SELECT tunnel_public_key FROM automatic_enrollment_devices').all()
        .map(row => row.tunnel_public_key), [recreated.tunnelPublicKey]);
    // A rerun with the replacement key is the normal path again, and the old key no longer matches.
    assert.equal(reserveAutomaticGateway(store.db, recreated, [18444]).id, profile.id);
    assert.throws(() => reserveAutomaticGateway(store.db, original, [18444], { canReplace: () => true }), { status: 409 });
    // A different device with the same MAC address (other SSH host key) still gets its own suffixed ID.
    const clone = reserveAutomaticGateway(store.db, device('other-box'), [18444], { canReplace: () => true });
    assert.match(clone.id, /^gw7fcbf460-[a-f0-9]{8}$/);
});

test('exhausted automatic port ranges roll back without leaking identities or profiles', t => {
    const store = database(t);
    saveAutomaticSettings(store.db, { ...automaticOptions, portStart: 20000, portEnd: 20002 });
    reserveAutomaticGateway(store.db, device('available'), [18444]);
    assert.throws(() => reserveAutomaticGateway(store.db, device('exhausted'), [18444]), { status: 503 });
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count, 1);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM automatic_enrollment_devices').get().count, 1);
});

test('upgrading automatic enrollment preserves settings without implicitly allowing global re-enrollment', t => {
    const store = database(t);
    store.db.prepare('UPDATE automatic_enrollment SET token_hash = ? WHERE id = 1').run(hash('global'));
    store.db.exec('ALTER TABLE automatic_enrollment DROP COLUMN allow_reenrollment');
    // Databases from before the column existed also predate numbered migrations.
    store.db.exec('PRAGMA user_version = 0');
    store.db.close();
    store.db = openDatabase(store.directory).db;
    const settings = automaticSettings(store.db);
    assert.equal(settings.allow_reenrollment, 0);
    assert.equal(settings.enabled, 1);
    assert.equal(settings.token_hash, hash('global'));
});

test('global re-enrollment requires explicit policy and never activates a revoked gateway before relay installation', t => {
    const store = database(t);
    const input = device('global-original');
    const profile = reserveAutomaticGateway(store.db, input, [18444]);
    const registry = new GatewayRegistry(store.db);
    registry.add({
        id: profile.id, name: profile.name, label: 'Keep this label', webHost: 'localhost', webPort: 443,
        browserPort: profile.browser_port, webTunnelPort: profile.web_tunnel_port, sshTunnelPort: profile.ssh_tunnel_port,
        sshFingerprint: input.sshFingerprint, tunnelPublicKey: input.tunnelPublicKey, revoked: true
    });
    assert.throws(() => reserveAutomaticGateway(store.db, input, [18444]), { status: 410 });
    saveAutomaticSettings(store.db, { ...automaticOptions, allowReenrollment: true });
    const newCredential = { ...input, deviceSecret: hash('renewed-device') };
    assert.throws(() => reserveAutomaticGateway(store.db, newCredential, [18444]), { status: 409 });
    const renewed = reserveAutomaticGateway(store.db, { ...newCredential, previousDeviceSecret: input.deviceSecret }, [18444]);
    assert.equal(renewed.id, profile.id);
    assert.equal(renewed.browser_port, profile.browser_port);
    assert.equal(renewed.token_hash, hash(hash('renewed-device')));
    assert.equal(registry.get(profile.id).revoked, true);
    assert.equal(registry.get(profile.id).label, 'Keep this label');
    registry.replace({ ...registry.get(profile.id), revoked: false });
    assert.throws(() => reserveAutomaticGateway(store.db, input, [18444]), { status: 409 });
    saveAutomaticSettings(store.db, { ...automaticOptions, allowReenrollment: true, enabled: false });
    assert.throws(() => reserveAutomaticGateway(store.db, input, [18444]), { status: 403 });
});

test('Gaia ifconfig and modern ip outputs supply the selected interface identity', { skip: !shellAvailable }, () => {
    const script = fs.readFileSync(path.join(__dirname, '..', 'gateway-enrollment.sh'), 'utf8');
    const functions = script.slice(0, script.lastIndexOf('\ncase "${1:-}" in'));
    const gaia = 'Mgmt Link encap:Ethernet HWaddr 00:1C:7F:CB:F4:60\\n          inet addr:192.168.10.82 Bcast:192.168.10.255 Mask:255.255.255.0\\n';
    const run = (mode, commands) => {
        const result = spawnSync(shell, ['-s'], {
            input: functions + '\n' + commands +
                '\nprofile_interface=Mgmt; profile_identity_mode=' + mode + '; interface_identity\n',
            encoding: 'utf8'
        });
        assert.equal(result.status, 0, result.stderr);
        return result.stdout;
    };
    const fallback = "ip() { return 1; }; ifconfig() { printf '" + gaia + "'; }";
    assert.equal(run('interface-mac', fallback), '00:1C:7F:CB:F4:60');
    assert.equal(run('interface-ipv4', fallback), '192.168.10.82');
    assert.equal(run('interface-mac', "ip() { printf '2: Mgmt link/ether 00:1c:7f:cb:f4:60 brd ff:ff:ff:ff:ff:ff\\n'; }"), '00:1c:7f:cb:f4:60');
    assert.equal(run('interface-ipv4', "ip() { printf '2: Mgmt inet 192.168.10.82/24 scope global Mgmt\\n'; }"), '192.168.10.82');
});

test('public IP retries preserve observations and confirmed reconnects respect the retry interval', { skip: !shellAvailable }, t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-public-ip-test-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const script = fs.readFileSync(path.join(__dirname, '..', 'gateway-enrollment.sh'), 'utf8');
    const functions = script.slice(0, script.lastIndexOf('\ncase "${1:-}" in'));
    const fixture = String.raw`
run_dir=$1
printf '0\n' > "$run_dir/clock"
public_ip_retry_time() { cat "$run_dir/clock"; }
public_ip_observation_time() { printf '%s' "$((1700000000000 + $(public_ip_retry_time) * 1000))"; }
public_ip_address() {
    now=$(public_ip_retry_time)
    printf '%s %s\n' "$now" "$1" >> "$run_dir/calls"
    if [ "$1" = 6 ]; then printf '2606:4700::1111'; return; fi
    if [ "$now" -eq 30 ]; then printf '8.8.8.8'; fi
}
wait_for_public_ip_refresh() {
    printf '%s\n' "$1" >> "$run_dir/delays"
    case "$(wc -l < "$run_dir/delays" | tr -d ' ')" in
        1) printf '30\n' > "$run_dir/clock"; return 124 ;;
        2) printf '31\n' > "$run_dir/clock"; printf 'refresh' ;;
        3) printf '32\n' > "$run_dir/clock"; printf 'refresh' ;;
        4) printf '60\n' > "$run_dir/clock"; return 124 ;;
        5) printf '61\n' > "$run_dir/clock"; return 124 ;;
        6) printf 'stop' ;;
    esac
}
report_public_ips
`;
    const result = spawnSync(shell, ['-s', directory], {
        input: functions + '\n' + fixture, encoding: 'utf8', timeout: 5000
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const read = name => fs.readFileSync(path.join(directory, name), 'utf8').trim().split('\n');
    assert.deepEqual(read('delays'), ['30', '270', '29', '28', '1', '29']);
    assert.deepEqual(read('calls'), ['0 4', '0 6', '30 4', '31 6', '60 4', '61 6']);
    assert.deepEqual(JSON.parse('{' + read('public-ip.fields').join('').slice(1) + '}'), {
        publicIpv4: '8.8.8.8', publicIpv6: '2606:4700::1111',
        publicIpv4ObservedAt: 1700000030000, publicIpv6ObservedAt: 1700000061000
    });
});

test('public IP reporter shutdown does not signal a retained PID', { skip: !shellAvailable || process.platform !== 'linux' }, t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-public-ip-stop-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const script = fs.readFileSync(path.join(__dirname, '..', 'gateway-enrollment.sh'), 'utf8');
    const functions = script.slice(0, script.lastIndexOf('\ncase "${1:-}" in'));
    const fixture = String.raw`
run_dir=$1
public_ip_pid=
kill() { printf 'unexpected signal to %s\n' "$*" >&2; return 1; }
public_ip_lookup=off
start_public_ip_reporter
[ -z "$public_ip_pid" ]
public_ip_lookup=https://ip.example.test
public_ip_address() { printf ''; }
wait_for_public_ip_refresh() {
    : > "$run_dir/waiting"
    bounded_command "$1" sh -c 'IFS= read -r stop <&8'
}
start_public_ip_reporter
while [ ! -f "$run_dir/waiting" ]; do sleep 0.01; done
stop_public_ip_reporter
[ -z "$public_ip_pid" ]

start_public_ip_reporter
exec 9>&-
wait "$public_ip_pid" || true
public_ip_pid=

report_public_ips() { return 1; }
start_public_ip_reporter
wait "$public_ip_pid" || true
stop_public_ip_reporter
[ -z "$public_ip_pid" ]
`;
    const result = spawnSync(shell, ['-s', directory], {
        input: functions + '\n' + fixture, encoding: 'utf8', timeout: 5000
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
});

test('connector cleanup signals only a child of the expected process', { skip: !shellAvailable || process.platform !== 'linux' }, () => {
    const script = fs.readFileSync(path.join(__dirname, '..', 'gateway-enrollment.sh'), 'utf8');
    const functions = script.slice(0, script.lastIndexOf('\ncase "${1:-}" in'));
    const fixture = String.raw`
read -r owner _ < /proc/self/stat
sleep 60 &
child=$!
trap 'command kill "$child" 2>/dev/null || true' EXIT
kill() { printf '%s\n' "$2"; }
printf 'child %s\n' "$child"
signal_owned_child "$child" "$1"
signal_owned_child "$1" "$owner"
signal_owned_child "$child" "$owner"
`;
    const result = spawnSync(shell, ['-s', String(process.pid)], {
        input: functions + '\n' + fixture, encoding: 'utf8', timeout: 5000
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^child (\d+)\n\1\n$/);
});

test('HTTPS reusable enrollment isolates devices, and generated bundles retain identity across reruns', { timeout: 60000 }, async t => {
    const store = database(t);
    const probe = net.createServer().listen(0, '127.0.0.1');
    await once(probe, 'listening');
    const port = probe.address().port;
    await new Promise(resolve => probe.close(resolve));
    const hostKey = { public: generatePublicKey() };
    const hostKeyFile = path.join(store.directory, 'host.pub');
    fs.writeFileSync(hostKeyFile, hostKey.public);
    const config = createEnrollmentConfig({
        listenHost: '127.0.0.1', port, tlsCertFile: cert, tlsKeyFile: key,
        relay: { platform: 'Linux', target: 'tunnel@localhost', password: 'test-password', hostPublicKeyFile: hostKeyFile },
        gateways: {}
    }, store.directory);
    config.store = store;
    config.enrollmentCaFile = cert;
    config.tokenLookup = store.db.prepare('SELECT token_hash FROM enrollment_profiles WHERE id = ?');
    const secret = hash('shared');
    store.db.prepare('UPDATE automatic_enrollment SET token_hash = ? WHERE id = 1').run(hash(secret));
    const invite = profile => ['gateway-access-v1', profile.id, 'tunnel@localhost', hostKey.public,
        profile.web_tunnel_port, profile.ssh_tunnel_port, profile.web_port].join('\n') + '\n';
    let simulateBusy = false;
    let retry;
    let automaticRequests = 0;
    let leaseRequests = 0;
    let supportsBundleTags = true;
    const tagRequestStatuses = [];
    const appliedBundleTags = [];
    const registry = new GatewayRegistry(store.db);
    const server = startEnrollmentServer(config, {
        readBody,
        automatic(input) {
            automaticRequests++;
            if (simulateBusy) {
                simulateBusy = false;
                retry = { key: input.tunnelPublicKey, credential: hash(input.deviceSecret) };
                return { status: 503, error: 'Another gateway change is in progress.' };
            }
            if (retry) {
                assert.equal(input.tunnelPublicKey, retry.key);
                assert.equal(hash(input.deviceSecret), retry.credential);
                retry = undefined;
            }
            const profile = reserveAutomaticGateway(store.db, input, [port, 8080], { canReplace: () => true });
            config.profiles.set(profile.id, { settings: profileSettings(profile), tokenHash: Buffer.from(profile.token_hash, 'hex') });
            const existing = registry.get(profile.id);
            if (existing) registry.replace({ ...existing, tunnelPublicKey: input.tunnelPublicKey, revoked: false });
            else registry.add({
                id: profile.id, name: profile.name, webHost: profile.web_host, webPort: profile.web_port,
                browserPort: profile.browser_port, webTunnelPort: profile.web_tunnel_port, sshTunnelPort: profile.ssh_tunnel_port,
                sshFingerprint: input.sshFingerprint, tunnelPublicKey: input.tunnelPublicKey
            });
            return { status: 201, invite: invite(profile) };
        },
        enroll(input) {
            if (registry.get(input.id)?.revoked) return { status: 410, error: 'This gateway was unregistered.' };
            return { status: 200, invite: invite(store.db.prepare('SELECT * FROM enrollment_profiles WHERE id = ?').get(input.id)) };
        },
        lease(id) {
            leaseRequests++;
            return registry.get(id)?.revoked ? { status: 410, error: 'This gateway was unregistered.' } : { status: 204 };
        },
        applyBundleTags(id) {
            if (!supportsBundleTags) return { status: 404, error: 'Unknown enrollment endpoint.' };
            appliedBundleTags.push(id);
            return { status: 204 };
        },
        unregister(id) {
            registry.replace({ ...registry.get(id), revoked: true });
            return { status: 204 };
        }
    });
    server.on('request', (req, res) => {
        if (req.url === '/api/enroll/automatic/access-tags') res.once('finish', () => tagRequestStatuses.push(res.statusCode));
    });
    await once(server, 'listening');
    t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
    const post = (route, credential, input) => new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1', servername: 'localhost', port, ca: fs.readFileSync(cert),
            path: '/api/enroll' + route, method: 'POST',
            headers: { Authorization: 'Bearer ' + credential, 'Content-Type': 'application/json' }
        }, res => {
            let body = '';
            res.on('data', chunk => { body += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, body }));
        });
        req.on('error', reject);
        req.end(JSON.stringify(input));
    });
    const first = device('http-first');
    const second = device('http-second');
    assert.equal((await post('/automatic', hash('wrong'), first)).status, 401);
    assert.equal((await post('/automatic', secret, { ...first, deviceSecret: [first.deviceSecret] })).status, 400);
    const registered = await post('/automatic', secret, first);
    assert.equal(registered.status, 201);
    const firstId = registered.body.split('\n')[1];
    const secondId = (await post('/automatic', secret, second)).body.split('\n')[1];
    assert.notEqual(firstId, secondId);
    assert.equal((await post('/lease', first.deviceSecret, { id: firstId })).status, 204);
    assert.equal((await post('/lease', first.deviceSecret, { id: secondId })).status, 401);
    assert.equal((await post('/lease', secret, { id: firstId })).status, 401);
    assert.equal((await post('/automatic', secret, { ...first, identityMode: 'public-ipv4', identityValue: '192.168.10.82' })).status, 400);
    saveAutomaticSettings(store.db, { ...automaticOptions, identityMode: 'public-ipv4' });
    const publicDevice = device('public', { identityMode: 'public-ipv4', identityValue: '8.8.8.8' });
    assert.equal((await post('/automatic', secret, publicDevice)).body.split('\n')[1], 'gw8-8-8-8');
    saveAutomaticSettings(store.db, { ...automaticOptions, identityMode: 'interface-ipv4', interfaceName: 'eth1' });
    const privateDevice = device('private', {
        identityMode: 'interface-ipv4', interfaceName: 'eth1', identityValue: '192.168.10.82'
    });
    assert.equal((await post('/automatic', secret, privateDevice)).body.split('\n')[1], 'gw192-168-10-82');
    saveAutomaticSettings(store.db, automaticOptions);
    if (process.platform !== 'win32') {
        const directory = path.join(store.directory, 'shell');
        const bin = path.join(directory, 'bin');
        fs.mkdirSync(bin, { recursive: true });
        const fixtures = {
            ssh: '#!/bin/sh\nif [ -f "$HOME/hold-ssh" ]; then touch "$HOME/ssh-running"; exec /bin/sleep 30; fi\nexit 0\n',
            sleep: '#!/bin/sh\nif [ "$1" = 15 ] && [ -f "$HOME/hold-ssh" ]; then exec /bin/sleep 0.05; fi\nexec /bin/sleep "$@"\n',
            ip: '#!/bin/sh\nexit 1\n',
            openssl: '#!/bin/sh\nexit 1\n',
            cpopenssl: '#!/bin/sh\nexit 1\n',
            clish: '#!/bin/sh\nexit 1\n',
            ifconfig: '#!/bin/sh\nprintf "Mgmt Link encap:Ethernet HWaddr 00:1C:7F:CB:F4:60\\n    inet addr:192.168.10.82 Bcast:192.168.10.255\\n"\n'
        };
        for (const [name, content] of Object.entries(fixtures)) fs.writeFileSync(path.join(bin, name), content, { mode: 0o700 });
        const bundle = await prepareEnrollmentBundle(config, 'automatic', secret, 'automatic-enroll.sh',
            'https://localhost:' + port, directory, hostKeyFile, automaticSettings(store.db));
        bundle.save();
        const run = (args = [path.join(directory, bundle.filename), '--once']) => new Promise((resolve, reject) => {
            const child = spawn(shell, args, {
                env: { ...process.env, HOME: directory, PATH: bin + ':/usr/bin:/bin', GATEWAY_PUBLIC_IP_LOOKUP: '', GATEWAY_APPLY_BOOTSTRAP_TAGS: '' }
            });
            child.stdin.end();
            let stderr = '';
            let stdout = '';
            const timeout = setTimeout(() => {
                child.kill();
                reject(new Error('Gateway bootstrap timed out: ' + stdout + stderr));
            }, 30000);
            child.stderr.on('data', chunk => { stderr += chunk; });
            child.stdout.on('data', chunk => { stdout += chunk; });
            child.once('error', reject);
            child.once('exit', code => {
                clearTimeout(timeout);
                code === 0 ? resolve(stderr) : reject(new Error('Gateway bootstrap failed: ' + stdout + stderr));
            });
        });
        simulateBusy = true;
        await run();
        assert.equal(retry, undefined);
        assert.deepEqual(tagRequestStatuses, []);
        const readAssigned = () => fs.readFileSync(path.join(directory, '.ssh', 'gateway-access-automatic.assigned'), 'utf8').trim();
        const assigned = readAssigned();
        assert.match(assigned, /^gw7fcbf460-[a-f0-9]{8}$/);
        const count = store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count;
        const rotated = hash('rotated');
        store.db.prepare('UPDATE automatic_enrollment SET token_hash = ? WHERE id = 1').run(hash(rotated));
        assert.match(await run(), /rejected this bundle for access tag updates/);
        assert.deepEqual(tagRequestStatuses, [401]);
        assert.deepEqual(appliedBundleTags, []);
        assert.equal(readAssigned(), assigned);
        assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count, count);
        const deviceSecret = fs.readFileSync(path.join(directory, '.ssh', 'gateway-access-automatic.token'), 'utf8');
        assert.equal((await post('/unregister', deviceSecret, { id: assigned })).status, 204);
        await assert.rejects(run(), /Invalid reusable enrollment credential/);
        const currentBundle = await prepareEnrollmentBundle(config, 'automatic', rotated, bundle.filename,
            'https://localhost:' + port, directory, hostKeyFile, automaticSettings(store.db));
        currentBundle.save();
        await assert.rejects(run(), /Global re-enrollment is disabled/);
        saveAutomaticSettings(store.db, { ...automaticOptions, allowReenrollment: true });
        await run();
        assert.equal(registry.get(assigned).revoked, false);
        assert.equal(readAssigned(), assigned);
        const automaticBeforeHealthyRerun = automaticRequests;
        await run();
        assert.deepEqual(tagRequestStatuses, [401, 204, 204]);
        assert.deepEqual(appliedBundleTags, [assigned, assigned]);
        assert.equal(automaticRequests, automaticBeforeHealthyRerun);
        const installed = path.join(directory, '.gateway-access', 'automatic');
        await run([path.join(installed, 'gateway-enrollment.sh'), 'enroll', '--once', path.join(installed, 'enrollment.profile')]);
        assert.deepEqual(tagRequestStatuses, [401, 204, 204]);
        supportsBundleTags = false;
        assert.doesNotMatch(await run(), /(?:rejected this bundle|Could not apply bundle access tags)/);
        assert.deepEqual(tagRequestStatuses, [401, 204, 204, 404]);
        supportsBundleTags = true;
        const oldTunnelKey = registry.get(assigned).tunnelPublicKey;
        const assignedKeyPath = path.join(directory, '.ssh', 'gateway-access-' + assigned);
        const automaticKeyPath = path.join(directory, '.ssh', 'gateway-access-automatic');
        fs.unlinkSync(assignedKeyPath);
        fs.unlinkSync(automaticKeyPath);
        await run();
        assert.notEqual(registry.get(assigned).tunnelPublicKey, oldTunnelKey);
        assert.equal(fs.readFileSync(assignedKeyPath, 'utf8'), fs.readFileSync(automaticKeyPath, 'utf8'));
        assert.equal(fs.readFileSync(automaticKeyPath + '.token', 'utf8'), deviceSecret);
        assert.equal((await post('/unregister', deviceSecret, { id: assigned })).status, 204);
        fs.unlinkSync(assignedKeyPath + '.invite');
        store.db.prepare('UPDATE enrollment_profiles SET token_hash = ? WHERE id = ?').run(hash('individual-replacement'), assigned);
        await assert.rejects(run(), /already bound to another device credential/);
        assert.equal(registry.get(assigned).revoked, true);
        store.db.prepare('UPDATE enrollment_profiles SET token_hash = ? WHERE id = ?').run(hash(deviceSecret), assigned);
        await run();
        assert.equal(registry.get(assigned).revoked, false);
        assert.equal(readAssigned(), assigned);
        assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count, count);
        // Running the bundle again replaces a connector that is still running instead of competing with it.
        const running = path.join(directory, 'ssh-running');
        const waitForConnector = async () => {
            for (let attempt = 0; attempt < 250 && !fs.existsSync(running); attempt++) {
                await new Promise(resolve => setTimeout(resolve, 20));
            }
            assert.ok(fs.existsSync(running), 'the connector must be running');
            fs.unlinkSync(running);
        };
        fs.writeFileSync(path.join(directory, 'hold-ssh'), '');
        const tagRequestsBeforeConnection = tagRequestStatuses.length;
        const firstConnector = run().then(() => 'exited', () => 'exited');
        await waitForConnector();
        const leasesAtStartup = leaseRequests;
        for (let attempt = 0; attempt < 250 && leaseRequests === leasesAtStartup; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 20));
        }
        assert.ok(leaseRequests > leasesAtStartup, 'the connector must renew its lease');
        assert.equal(tagRequestStatuses.length, tagRequestsBeforeConnection + 1);
        const pidFile = path.join(directory, '.gateway-access', 'automatic', 'enrollment.profile.pid');
        const firstPid = fs.readFileSync(pidFile, 'utf8').trim();
        const secondConnector = run().catch(() => undefined);
        await waitForConnector();
        assert.equal(await Promise.race([firstConnector, new Promise(resolve => setTimeout(resolve, 10000, 'still running'))]), 'exited');
        assert.notEqual(fs.readFileSync(pidFile, 'utf8').trim(), firstPid);
        assert.equal(readAssigned(), assigned);
        assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count, count);
        const requestsBeforeConnection = automaticRequests;
        const disconnected = assert.rejects(run(), /Gateway enrollment revoked or rejected\. Disconnecting/);
        for (let attempt = 0; attempt < 250 && !fs.existsSync(path.join(directory, 'ssh-running')); attempt++) {
            await new Promise(resolve => setTimeout(resolve, 20));
        }
        assert.ok(fs.existsSync(path.join(directory, 'ssh-running')), 'the connector must be running before revocation');
        assert.equal((await post('/unregister', deviceSecret, { id: assigned })).status, 204);
        await disconnected;
        await secondConnector;
        assert.equal(registry.get(assigned).revoked, true);
        assert.equal(automaticRequests, requestsBeforeConnection, 'a running connector must not undo revocation');
    }
    store.db.prepare('UPDATE automatic_enrollment SET enabled = 0 WHERE id = 1').run();
    assert.equal((await post('/automatic', secret, device('disabled'))).status, 401);
    assert.equal((await post('/lease', first.deviceSecret, { id: firstId })).status, 204);
});
