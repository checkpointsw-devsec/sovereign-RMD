'use strict';

// The portal runs on Linux only; this lets the suite also run on a Windows or macOS development machine.
process.env.GATEWAY_DEVELOPMENT_PLATFORM ||= 'true';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { utils } = require('ssh2');
const totp = require('../lib/totp');

const root = path.resolve(__dirname, '..');

test('TOTP matches RFC 6238 vectors and rejects replayed or malformed codes', () => {
    const secret = Buffer.from('12345678901234567890');
    assert.equal(totp.code(secret, totp.currentStep(59000)), '287082');
    assert.equal(totp.code(secret, totp.currentStep(1111111109000)), '081804');
    const now = 1111111109000;
    const step = totp.verify(secret, '081804', null, now);
    assert.equal(step, totp.currentStep(now));
    assert.equal(totp.verify(secret, '081804', step, now), null);
    assert.equal(totp.verify(secret, '08180', null, now), null);
    assert.equal(totp.verify(secret, 'abcdef', null, now), null);
    assert.equal(totp.base32(Buffer.from('foobar')), 'MZXW6YTBOI');
});

function request(port, url, options = {}) {
    return new Promise((resolve, reject) => {
        const req = http.request({
            host: '127.0.0.1', port, path: url, method: options.method || 'GET',
            headers: { Host: 'localhost:' + port, ...options.headers }
        }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
        });
        req.on('error', reject);
        req.end(options.body);
    });
}

async function freePort() {
    const probe = net.createServer().listen(0, '127.0.0.1');
    await once(probe, 'listening');
    const { port } = probe.address();
    await new Promise(resolve => probe.close(resolve));
    return port;
}

const base32Decode = text => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = 0;
    let value = 0;
    const bytes = [];
    for (const char of text.replace(/\s+/g, '')) {
        value = (value << 5) | alphabet.indexOf(char);
        bits += 5;
        if (bits >= 8) {
            bytes.push((value >>> (bits - 8)) & 255);
            bits -= 8;
        }
    }
    return Buffer.from(bytes);
};

test('portal security controls: headers, scoped API tokens, report-port isolation, MFA and throttling', { timeout: 60000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-security-test-'));
    const port = await freePort();
    fs.writeFileSync(path.join(directory, 'gateways.json'), '[]');
    // Throwaway credentials for this temporary portal instance, generated per run.
    const adminSecret = randomBytes(18).toString('base64url');
    const otherSecret = randomBytes(18).toString('base64url');
    const child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: root, env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: path.join(directory, 'gateways.json'),
            PORTAL_PORT: String(port), GATEWAY_ENROLLMENT_DISABLED: 'true', GATEWAY_ADDRESS_PORT: '',
            GATEWAY_REGISTRATION_TOKEN: '', GATEWAY_API_PORT: '', PORTAL_PUBLIC_ORIGIN: '', GATEWAY_PUBLIC_DOMAIN: ''
        }, stdio: ['ignore', 'pipe', 'pipe']
    });
    t.after(async () => {
        if (child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        fs.rmSync(directory, { recursive: true, force: true });
    });
    let output = '';
    let errors = '';
    child.stderr.on('data', chunk => { errors = (errors + chunk).slice(-4000); });
    const tokenFile = await new Promise((resolve, reject) => {
        const onData = chunk => {
            output += chunk;
            const found = /setup token written to (.+?) \(readable only/.exec(output);
            if (found) {
                child.stdout.off('data', onData);
                child.stdout.resume();
                resolve(found[1]);
            }
        };
        child.stdout.on('data', onData);
        child.once('exit', code => reject(new Error('Portal exited: ' + code + ' ' + errors)));
    });
    assert.equal(path.dirname(tokenFile), directory);
    assert.doesNotMatch(output, /[a-f0-9]{64}/, 'the setup token itself must not be printed');
    const setupToken = fs.readFileSync(tokenFile, 'utf8').trim();
    const origin = 'http://localhost:' + port;
    const post = (url, values, cookie, headers = {}) => request(port, url, {
        method: 'POST', headers: { Origin: origin, ...(cookie ? { Cookie: cookie } : {}), ...headers },
        body: new URLSearchParams(values).toString()
    });
    const sessionFrom = response => response.headers['set-cookie'].find(value => value.startsWith('portal_session=')).split(';')[0];

    assert.equal((await post('/setup', { token: setupToken, password: adminSecret, confirmation: adminSecret })).status, 303);
    assert.equal(fs.existsSync(tokenFile), false, 'the setup token file is deleted after setup');

    const loginPage = await request(port, '/');
    assert.equal(loginPage.headers['x-content-type-options'], 'nosniff');
    assert.equal(loginPage.headers['x-frame-options'], 'DENY');
    assert.match(loginPage.headers['content-security-policy'], /form-action 'self'/);
    assert.equal(loginPage.headers['strict-transport-security'], undefined, 'no HSTS on plain-HTTP local mode');
    assert.equal((await request(port, '/portal.css')).headers['x-content-type-options'], 'nosniff');

    const wrong = await post('/login', { username: 'admin', password: otherSecret });
    assert.equal(wrong.status, 401);
    assert.match(wrong.body, /Invalid username or password\./);
    const login = await post('/login', { username: 'admin', password: adminSecret });
    assert.equal(login.status, 303);
    let cookie = sessionFrom(login);

    // Scoped API tokens: shown once, limited to their scopes, revocable.
    const created = await post('/api-tokens', { action: 'create', name: 'ci pipeline', scope: 'register', validity: '30' }, cookie);
    assert.equal(created.status, 201);
    const apiToken = /gwa_[0-9a-f]{64}/.exec(created.body)[0];
    assert.doesNotMatch((await request(port, '/api-tokens', { headers: { Cookie: cookie } })).body, new RegExp(apiToken));
    const api = (method, url, body, bearer = apiToken) => request(port, url, {
        method, headers: { Authorization: 'Bearer ' + bearer, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body)
    });
    const tunnelKey = () => {
        const { publicKey } = require('node:crypto').generateKeyPairSync('ed25519');
        const key = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
        const header = Buffer.from('0000000b7373682d6564323535313900000020', 'hex');
        return 'ssh-ed25519 ' + Buffer.concat([header, key]).toString('base64');
    };
    const first = {
        id: 'branch-one', name: 'Branch one', webHost: 'localhost', webPort: 443, browserPort: 21001, webTunnelPort: 21002,
        sshTunnelPort: 21003, sshFingerprint: 'SHA256:' + 'A'.repeat(43), tunnelPublicKey: tunnelKey(), reportRelayPort: 18080
    };
    assert.equal((await api('POST', '/api/gateways', first)).status, 201);
    assert.equal((await api('POST', '/api/gateways', first, 'gwa_' + '0'.repeat(64))).status, 401);
    // A tunnel key must never be allowed to open another gateway's tunnel port as its "report" port.
    const second = { ...first, id: 'branch-two', name: 'Branch two', browserPort: 21011, webTunnelPort: 21012, sshTunnelPort: 21013,
        tunnelPublicKey: tunnelKey(), reportRelayPort: first.sshTunnelPort };
    assert.equal((await api('POST', '/api/gateways', second)).status, 400);
    assert.equal((await api('DELETE', '/api/gateways/branch-one')).status, 401, 'register scope cannot unregister');
    assert.equal((await api('DELETE', '/api/gateways/gw7FCBF460')).status, 401, 'legacy uppercase IDs reach the same authorization');

    // Local gateway listeners use their own loopback address so gateway pages cannot share cookies.
    const dashboard = await request(port, '/', { headers: { Cookie: cookie } });
    assert.match(dashboard.headers['content-security-policy'], /form-action 'self' http:\/\/127\.1\.82\.9:21001/);
    const launch = await post('/web?id=branch-one', {}, cookie);
    assert.equal(launch.status, 303);
    assert.equal(new URL(launch.headers.location).host, '127.1.82.9:21001');

    const tokenId = /name="id" value="([0-9a-f-]{36})"/.exec((await request(port, '/api-tokens', { headers: { Cookie: cookie } })).body)[1];
    assert.equal((await post('/api-tokens', { action: 'revoke', id: tokenId }, cookie)).status, 200);
    assert.equal((await api('POST', '/api/gateways', { ...first, id: 'branch-three', browserPort: 21021, webTunnelPort: 21022,
        sshTunnelPort: 21023, tunnelPublicKey: tunnelKey() })).status, 401);

    // Two-step verification: enroll, then sign in with a fresh code; a replayed code is refused.
    const setup = await post('/account/mfa', { action: 'start' }, cookie);
    assert.equal(setup.status, 200);
    const secret = base32Decode(/<code class="secret-key">([A-Z2-7 ]+)<\/code>/.exec(setup.body)[1]);
    const step = totp.currentStep();
    assert.equal((await post('/account/mfa', { action: 'enable', code: totp.code(secret, step) }, cookie)).status, 303);
    assert.equal((await post('/logout', {}, cookie)).status, 303);
    const password = await post('/login', { username: 'admin', password: adminSecret });
    assert.equal(password.status, 200);
    assert.match(password.body, /Two-step verification/);
    assert.equal(password.headers['set-cookie'].some(value => value.startsWith('portal_session=')), false);
    const pending = password.headers['set-cookie'].find(value => value.startsWith('portal_login=')).split(';')[0];
    assert.equal((await post('/login/mfa', { code: totp.code(secret, step) }, pending)).status, 401, 'replayed code');
    const verified = await post('/login/mfa', { code: totp.code(secret, step + 1) }, pending);
    assert.equal(verified.status, 303);
    cookie = sessionFrom(verified);

    const pendingLogin = async () => {
        const response = await post('/login', { username: 'admin', password: adminSecret });
        assert.equal(response.status, 200);
        return response.headers['set-cookie'].find(value => value.startsWith('portal_login=')).split(';')[0];
    };
    const expectExpired = async pendingCookie => {
        const response = await post('/login/mfa', { code: totp.code(secret, totp.currentStep()) }, pendingCookie);
        assert.equal(response.status, 401);
        assert.match(response.body, /Your sign-in expired/);
        assert.equal(response.headers['set-cookie'].some(value => value.startsWith('portal_session=')), false);
    };
    const beforeSignout = await pendingLogin();
    assert.equal((await post('/account/sessions', { action: 'others' }, cookie)).status, 303);
    await expectExpired(beforeSignout);
    assert.match((await request(port, '/password', { headers: { Cookie: cookie } })).body, /Active sessions/);

    const auditLog = await request(port, '/audit', { headers: { Cookie: cookie } });
    for (const event of ['api token created', 'gateway registered', 'portal mfa enabled', 'portal mfa failed', 'portal login failed']) {
        assert.match(auditLog.body, new RegExp(event), event);
    }

    const beforeReset = await pendingLogin();
    const newPassword = randomBytes(18).toString('base64url');
    assert.equal((await post('/password', { current: adminSecret, password: newPassword, confirmation: newPassword }, cookie)).status, 303);
    await expectExpired(beforeReset);
    assert.equal((await post('/login', { username: 'admin', password: adminSecret })).status, 401);
    assert.match((await post('/login', { username: 'admin', password: newPassword })).body, /Two-step verification/);

    // Per-source throttling stops spraying one password across many usernames.
    for (let i = 0; i < 30; i++) await post('/login', { username: 'spray-' + i, password: otherSecret });
    assert.equal((await post('/login', { username: 'admin', password: adminSecret })).status, 429);
});

test('relay sign-in can switch to the portal SSH key and then keeps no relay password', async t => {
    const { openDatabase } = require('../lib/portal-database');
    const { saveSettings } = require('../lib/enrollment-database');
    const { storedEnrollment } = require('../lib/enrollment');
    const { ensureRelayKey } = require('../lib/relay-management-key');
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-relay-key-test-'));
    const store = openDatabase(directory);
    t.after(() => {
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const hostKey = path.join(directory, 'relay.pub');
    fs.copyFileSync(require.resolve('ssh2/test/fixtures/keyParser/openssh_new_ed25519.pub'), hostKey);
    const settings = {
        listenHost: '127.0.0.1', port: 18444,
        tlsCertFile: require.resolve('ssh2/test/fixtures/https_cert.pem'), tlsKeyFile: require.resolve('ssh2/test/fixtures/https_key.pem'),
        relay: { platform: 'Linux', target: 'tunnel@localhost', hostPublicKeyFile: hostKey, password: randomBytes(12).toString('hex') }
    };
    await saveSettings(store, settings);
    assert.ok(storedEnrollment(store).relay.password);
    await assert.rejects(saveSettings(store, { ...settings, relay: { ...settings.relay, auth: 'key', password: '' } }), /Generate/);
    const key = await ensureRelayKey(store);
    assert.match(key.public_key, /^ssh-ed25519 [A-Za-z0-9+/]+ gateway-access-portal$/);
    assert.equal((await ensureRelayKey(store)).public_key, key.public_key, 'the key is generated once');
    await saveSettings(store, { ...settings, relay: { ...settings.relay, auth: 'key', password: '' } });
    const relay = storedEnrollment(store).relay;
    assert.equal(relay.password, undefined);
    assert.equal(utils.parseKey(relay.privateKey).type, 'ssh-ed25519');
    const row = store.db.prepare('SELECT relay_auth, private_key FROM enrollment_settings, relay_management_key').get();
    assert.equal(row.relay_auth, 'key');
    assert.ok(!Buffer.from(row.private_key).toString('latin1').includes('PRIVATE KEY'), 'the private key is stored encrypted');
});
