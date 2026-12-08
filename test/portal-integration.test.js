'use strict';

// The portal runs on Linux only; this lets the suite also run on a Windows or macOS development machine.
process.env.GATEWAY_DEVELOPMENT_PLATFORM ||= 'true';

const assert = require('node:assert/strict');
const { spawn, execFileSync } = require('node:child_process');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const httpProxy = require('http-proxy');
const { Server, utils } = require('ssh2');
const WebSocket = require('ws');
const { openDatabase } = require('../lib/portal-database');
const { GatewayRegistry } = require('../lib/gateway-registry');
const { saveSettings, saveProfile } = require('../lib/enrollment-database');
const { prepareEnrollmentBundle } = require('../lib/enrollment-bundle');
const { ApiTokens } = require('../lib/api-tokens');
const { Alerts } = require('../lib/alerts');

const root = path.resolve(__dirname, '..');
const portalHost = 'portal.webportal.example.com';
const portalOrigin = 'https://' + portalHost;
const gatewayPublicDomain = 'github.io';
const cert = require.resolve('ssh2/test/fixtures/https_cert.pem');
const key = require.resolve('ssh2/test/fixtures/https_key.pem');

function newTunnelKey() {
    const { publicKey } = generateKeyPairSync('ed25519');
    const bytes = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
    const header = Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.from([0, 0, 0, 32])]);
    return 'ssh-ed25519 ' + Buffer.concat([header, bytes]).toString('base64');
}

function setupTokenFrom(child) {
    let output = '';
    return new Promise((resolve, reject) => {
        const onData = chunk => {
            output += chunk;
            const found = /Initial admin setup token written to (.+?) \(readable only/.exec(output);
            if (found) {
                // The file is deleted after setup, so read it once.
                child.stdout.off('data', onData);
                child.stdout.resume();
                resolve(fs.readFileSync(found[1], 'utf8').trim());
            }
            if (output.length > 65536) output = output.slice(-4096);
        };
        child.stdout.on('data', onData);
        child.once('error', reject);
        child.once('exit', code => reject(new Error('Portal exited before setup: ' + code)));
    });
}

function removeDatabase(directory) {
    for (const name of ['portal.sqlite3', 'portal.sqlite3-wal', 'portal.sqlite3-shm', 'enrollment.key']) {
        const file = path.join(directory, name);
        if (fs.existsSync(file)) fs.unlinkSync(file);
    }
}

// Gateway browser listeners use a per-gateway loopback address (127.1.x.y) in local mode.
const loopbackFor = port => '127.1.' + (port >> 8) + '.' + (port & 255);

function request(port, host, url, options = {}) {
    const literal = /^(127(?:\.\d{1,3}){3}):\d+$/.exec(host)?.[1];
    return new Promise((resolve, reject) => {
        const req = http.request({
            host: literal || '127.0.0.1', port, path: url, method: options.method || 'GET',
            agent: false,
            headers: { Host: host, 'X-Forwarded-Proto': 'https', ...options.headers }
        }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
        });
        req.on('error', reject);
        req.end(options.body);
    });
}

async function listen(server) {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return server.address().port;
}

function forward(target, sockets) {
    return net.createServer(client => {
        const upstream = net.connect(target, '127.0.0.1');
        for (const socket of [client, upstream]) {
            sockets.add(socket);
            socket.once('close', () => sockets.delete(socket));
        }
        client.on('error', () => upstream.destroy());
        upstream.on('error', () => client.destroy());
        client.pipe(upstream).pipe(client);
    });
}

function openTerminal(port, id, cookie) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket('ws://127.0.0.1:' + port + '/terminal?id=' + id, {
            headers: { Host: portalHost, Origin: portalOrigin, Cookie: cookie, 'X-Forwarded-Proto': 'https' }
        });
        ws.once('error', reject);
        ws.once('unexpected-response', (_req, res) => reject(new Error('Upgrade returned ' + res.statusCode)));
        ws.once('open', () => ws.send(JSON.stringify({ username: 'test', password: 'test', rows: 24, cols: 80 })));
        ws.on('message', data => {
            if (data.toString().includes('"ready":true')) resolve(ws);
        });
    });
}

test('local portal remains available without reverse-proxy settings', { timeout: 15000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-local-test-'));
    const registry = path.join(directory, 'gateways.json');
    fs.writeFileSync(registry, '[]');
    const probe = net.createServer();
    const port = await listen(probe);
    await new Promise(resolve => probe.close(resolve));
    const child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: root,
        env: {
            ...process.env, GATEWAY_DATA_DIR: directory,
            PORTAL_PORT: String(port), GATEWAYS_FILE: registry, GATEWAY_ENROLLMENT_DISABLED: 'true',
            GATEWAY_ADDRESS_PORT: '', GATEWAY_REGISTRATION_TOKEN: '',
            PORTAL_PUBLIC_ORIGIN: '', GATEWAY_PUBLIC_DOMAIN: ''
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    const setupToken = setupTokenFrom(child);
    t.after(async () => {
        if (child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        removeDatabase(directory);
        fs.unlinkSync(registry);
        fs.rmdirSync(directory);
    });
    let response;
    for (let i = 0; i < 100; i++) {
        try {
            response = await request(port, 'localhost:' + port, '/');
            break;
        } catch (error) {
            if (error.code !== 'ECONNREFUSED') throw error;
            await new Promise(resolve => setTimeout(resolve, 50));
        }
    }
    assert.equal(response?.status, 200);
    assert.match(response.body, /initial-setup/);
    for (const asset of ['/setup-modal.js', '/terminal.js', '/enrollment-token.js', '/portal.css', '/xterm.js', '/xterm.css']) {
        assert.equal((await request(port, 'localhost:' + port, asset)).status, 200, asset);
    }
    const origin = 'http://localhost:' + port;
    const post = (url, values, cookie) => request(port, 'localhost:' + port, url, {
        method: 'POST', headers: { Origin: origin, ...(cookie ? { Cookie: cookie } : {}) },
        body: new URLSearchParams(values).toString()
    });
    const wrong = await post('/setup', { token: 'wrong', password: 'integration-test-password', confirmation: 'integration-test-password' });
    assert.equal(wrong.status, 401);
    const setup = await request(port, 'localhost:' + port, '/setup', {
        method: 'POST', headers: { Origin: 'http://localhost:' + port },
        body: new URLSearchParams({ token: await setupToken, password: 'integration-test-password', confirmation: 'integration-test-password' }).toString()
    });
    assert.equal(setup.status, 303);
    assert.equal((await post('/setup', { token: await setupToken, password: 'integration-test-password', confirmation: 'integration-test-password' })).status, 409);
    const login = await request(port, 'localhost:' + port, '/login', {
        method: 'POST', headers: { Origin: 'http://localhost:' + port }, body: 'username=admin&password=integration-test-password'
    });
    assert.equal(login.status, 303);
    assert.doesNotMatch(login.headers['set-cookie'][0], /;\s*Secure/i);
    const adminCookie = login.headers['set-cookie'][0].split(';')[0];
    const enrollmentSettings = await request(port, 'localhost:' + port, '/enrollment-settings', {
        headers: { Cookie: adminCookie }
    });
    assert.equal(enrollmentSettings.status, 200);
    assert.match(enrollmentSettings.body, /name="port"[^>]+value="8443"/);
    const profilePorts = [31001, 31002, 31003, 31004].map(value => value === port ? value + 100 : value);
    const profile = { action: 'save', id: 'test-gateway', name: 'Test gateway', webHost: 'localhost',
        webPort: '443', browserPort: String(profilePorts[0]), webTunnelPort: String(profilePorts[1]),
        sshTunnelPort: String(profilePorts[2]), reportRelayPort: String(profilePorts[3]) };
    assert.equal((await post('/enrollment-profiles', profile, adminCookie)).status, 303);
    assert.match((await request(port, 'localhost:' + port, '/enrollment-profiles?id=test-gateway', {
        headers: { Cookie: adminCookie }
    })).body, /Test gateway/);
    assert.equal((await post('/enrollment-profiles', { ...profile, id: 'other-gateway' }, adminCookie)).status, 409);
    assert.equal((await post('/enrollment-profiles', { action: 'delete', id: 'test-gateway' }, adminCookie)).status, 303);
    assert.equal((await post('/users', { action: 'create', username: 'operator', role: 'operator',
        password: 'operator-password', confirmation: 'operator-password' }, adminCookie)).status, 303);
    let operatorLogin = await post('/login', { username: 'operator', password: 'operator-password' });
    assert.equal(operatorLogin.status, 303);
    const operatorCookie = operatorLogin.headers['set-cookie'][0].split(';')[0];
    assert.equal((await request(port, 'localhost:' + port, '/users', { headers: { Cookie: operatorCookie } })).status, 403);
    assert.equal((await request(port, 'localhost:' + port, '/enrollment-settings', { headers: { Cookie: operatorCookie } })).status, 403);
    assert.equal((await request(port, 'localhost:' + port, '/automatic-enrollment', { headers: { Cookie: operatorCookie } })).status, 403);
    assert.equal((await post('/users', { action: 'disable', username: 'operator' }, adminCookie)).status, 303);
    assert.match((await request(port, 'localhost:' + port, '/', { headers: { Cookie: operatorCookie } })).body, /Sign in/i);
    assert.equal((await post('/login', { username: 'operator', password: 'operator-password' })).status, 401);
    assert.equal((await post('/users', { action: 'enable', username: 'operator' }, adminCookie)).status, 303);
    assert.equal((await post('/users', { action: 'reset', username: 'operator', password: 'replacement-password',
        confirmation: 'replacement-password' }, adminCookie)).status, 303);
    assert.equal((await post('/login', { username: 'operator', password: 'operator-password' })).status, 401);
    operatorLogin = await post('/login', { username: 'operator', password: 'replacement-password' });
    assert.equal(operatorLogin.status, 303);
    assert.equal((await post('/users', { action: 'delete', username: 'operator' }, adminCookie)).status, 303);
    assert.match((await request(port, 'localhost:' + port, '/', {
        headers: { Cookie: operatorLogin.headers['set-cookie'][0].split(';')[0] }
    })).body, /Sign in/i);
});

test('administrators configure automatic identities and save reusable bundles in the data directory', { timeout: 30000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-automatic-ui-test-'));
    const probes = [net.createServer(), net.createServer(), net.createServer()];
    const ports = [];
    for (const probe of probes) {
        ports.push(await listen(probe));
        await new Promise(resolve => probe.close(resolve));
    }
    const [port, enrollmentPort, apiPort] = ports;
    const hostKey = path.join(directory, 'relay.pub');
    fs.copyFileSync(require.resolve('ssh2/test/fixtures/keyParser/openssh_new_ed25519.pub'), hostKey);
    const store = openDatabase(directory);
    await saveSettings(store, {
        listenHost: '127.0.0.1', port: enrollmentPort, tlsCertFile: cert, tlsKeyFile: key,
        relay: { platform: 'Linux', target: 'tunnel@localhost', password: 'test-password', hostPublicKeyFile: hostKey }
    });
    new GatewayRegistry(store.db).initialize(path.join(directory, 'missing.json'), () => {});
    const tokens = new ApiTokens(store.db);
    const enrollmentToken = tokens.create('enrollment manager', ['enrollment'], 'admin', 1).secret;
    const statusToken = tokens.create('status monitor', ['status'], 'admin', 1).secret;
    store.db.close();
    const child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: root, env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: path.join(directory, 'missing.json'),
            PORTAL_PORT: String(port), GATEWAY_ENROLLMENT_DISABLED: '', GATEWAY_ENROLLMENT_CONFIG: '',
            GATEWAY_API_PORT: String(apiPort),
            GATEWAY_ADDRESS_PORT: '', GATEWAY_REGISTRATION_TOKEN: '', PORTAL_PUBLIC_ORIGIN: '', GATEWAY_PUBLIC_DOMAIN: ''
        }, stdio: ['ignore', 'pipe', 'pipe']
    });
    const setupToken = setupTokenFrom(child);
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    t.after(async () => {
        if (child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        fs.rmSync(directory, { recursive: true, force: true });
    });
    for (let attempt = 0; attempt < 100; attempt++) {
        if (child.exitCode !== null) throw new Error('Portal startup failed: ' + stderr);
        try {
            if ((await request(port, 'localhost:' + port, '/')).status === 200) break;
        } catch (error) {
            if (error.code !== 'ECONNREFUSED') throw error;
        }
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    const post = (url, values, cookie) => request(port, 'localhost:' + port, url, {
        method: 'POST', headers: { Origin: 'http://localhost:' + port, ...(cookie ? { Cookie: cookie } : {}) },
        body: new URLSearchParams(values).toString()
    });
    assert.equal((await post('/setup', {
        token: await setupToken, password: 'automatic-ui-password', confirmation: 'automatic-ui-password'
    })).status, 303);
    const login = await post('/login', { username: 'admin', password: 'automatic-ui-password' });
    const cookie = login.headers['set-cookie'][0].split(';')[0];
    const settingsPage = await request(port, 'localhost:' + port, '/enrollment-settings', { headers: { Cookie: cookie } });
    assert.match(settingsPage.body, new RegExp('name="port"[^>]+value="' + enrollmentPort + '"'));
    assert.match(settingsPage.body, /name="identityMode"/);
    assert.match(settingsPage.body, /value="interface-mac" selected/);
    const saved = await post('/enrollment-settings', {
        listenHost: '127.0.0.1', port: String(enrollmentPort), tlsCertFile: cert, tlsKeyFile: key,
        enrollmentCaFile: cert, platform: 'Linux', target: 'tunnel@localhost', hostPublicKeyFile: hostKey, relayPassword: '',
        automaticEnabled: 'yes', identityMode: 'interface-mac', interfaceName: 'Mgmt',
        allowGlobalReenrollment: 'yes',
        portStart: '10000', portEnd: '65000', automaticWebHost: 'localhost', automaticWebPort: '443'
    }, cookie);
    assert.equal(saved.status, 303, saved.body);
    const updatedSettings = await request(port, 'localhost:' + port, '/enrollment-settings', { headers: { Cookie: cookie } });
    assert.match(updatedSettings.body, /name="allowGlobalReenrollment" value="yes" checked/);
    const bundlePage = await post('/automatic-enrollment', {
        secret: 'a'.repeat(64), filename: 'fleet-enroll.sh', origin: 'https://localhost:' + enrollmentPort,
        confirm: 'yes', accessTags: 'field, north, field'
    }, cookie);
    assert.equal(bundlePage.status, 200, bundlePage.body);
    const bundle = path.join(directory, 'enrollments', 'fleet-enroll.sh');
    assert.ok(fs.existsSync(bundle));
    assert.match(bundlePage.body, /Reusable bundle saved:/);
    assert.ok(bundlePage.body.includes(bundle));
    const content = fs.readFileSync(bundle, 'utf8');
    assert.ok(content.includes("bootstrap_identity_mode='interface-mac'"));
    assert.ok(content.includes("bootstrap_interface='Mgmt'"));
    const savedStore = openDatabase(directory);
    try {
        const bundleSettings = savedStore.db.prepare('SELECT access_tags FROM automatic_enrollment WHERE id = 1').get();
        assert.deepEqual(JSON.parse(bundleSettings.access_tags), ['field', 'north']);
    } finally {
        savedStore.db.close();
    }
    const api = (method, endpoint, data, token = enrollmentToken) => request(apiPort, 'localhost:' + apiPort, endpoint, {
        method, headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: data === undefined ? undefined : JSON.stringify(data)
    });
    const bundleApi = '/api/enrollment/automatic/bundle';
    const update = { secret: 'b'.repeat(64), filename: 'next-fleet-enroll.sh', origin: 'https://localhost:' + enrollmentPort,
        validityDays: 1, accessTags: ['west', 'west'] };
    assert.equal((await api('POST', bundleApi, update, statusToken)).status, 401);
    assert.equal((await api('POST', bundleApi, { ...update, secret: 'a'.repeat(64) })).status, 409);
    assert.equal((await api('POST', bundleApi, { ...update, accessTags: 'west' })).status, 400);
    const updatedBundle = await api('POST', bundleApi, update);
    assert.equal(updatedBundle.status, 201, updatedBundle.body);
    const { filename, expiresAt, accessTags } = JSON.parse(updatedBundle.body);
    assert.equal(filename, update.filename);
    assert.deepEqual(accessTags, ['west']);
    assert.ok(fs.existsSync(path.join(directory, 'enrollments', filename)));
    assert.ok(!updatedBundle.body.includes(update.secret));
    const enrollment = await api('GET', '/api/enrollment/settings');
    assert.equal(enrollment.status, 200);
    assert.deepEqual(JSON.parse(enrollment.body).automatic.bundle, { active: true, expiresAt, accessTags });
});

test('revoked gateway restoration requires device proof and successful relay updates', { timeout: 30000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-global-reenroll-test-'));
    const store = openDatabase(directory);
    let child;
    t.after(async () => {
        if (child && child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const ports = [];
    for (let index = 0; index < 10; index++) {
        const probe = net.createServer();
        ports.push(await listen(probe));
        await new Promise(resolve => probe.close(resolve));
    }
    const [port, enrollmentPort, browserStart, legacyBrowserPort, legacyWebPort, legacySshPort,
        individualBrowserPort, individualWebPort, individualSshPort, individualReportPort] = ports;
    const hostKey = path.join(directory, 'relay.pub');
    const publicKey = fs.readFileSync(require.resolve('ssh2/test/fixtures/keyParser/openssh_new_ed25519.pub'), 'utf8')
        .trim().split(/\s+/).slice(0, 2).join(' ');
    fs.writeFileSync(hostKey, publicKey);
    await saveSettings(store, {
        listenHost: '127.0.0.1', port: enrollmentPort, tlsCertFile: cert, tlsKeyFile: key,
        relay: { platform: 'Linux', target: 'tunnel@localhost', password: 'test-password', hostPublicKeyFile: hostKey },
        automatic: {
            enabled: true, allowReenrollment: true, identityMode: 'interface-mac', interfaceName: 'Mgmt',
            portStart: Math.min(browserStart, 65530), portEnd: 65535, webHost: 'localhost', webPort: 443
        }
    });
    const registry = path.join(directory, 'missing.json');
    const registryStore = new GatewayRegistry(store.db);
    registryStore.initialize(registry, () => {});
    const globalSecret = 'a'.repeat(64);
    const deviceSecret = 'b'.repeat(64);
    const renewedSecret = 'c'.repeat(64);
    const digest = value => createHash('sha256').update(value).digest('hex');
    const legacyId = 'Legacy-Lab';
    const aliasId = legacyId.toLowerCase();
    const legacySecret = 'e'.repeat(64);
    const aliasSecret = 'f'.repeat(64);
    saveProfile(store.db, legacyId, { tokenHash: digest(legacySecret) });
    const individualId = 'individual-lab';
    const individualSecret = '1'.repeat(64);
    const individualTags = ['individual <pilot>'];
    saveProfile(store.db, individualId, {
        name: 'Individual lab', webHost: 'localhost', webPort: 443, browserPort: individualBrowserPort,
        webTunnelPort: individualWebPort, sshTunnelPort: individualSshPort, reportRelayPort: individualReportPort,
        tokenHash: digest(individualSecret), accessTags: individualTags
    });
    // Before case checks were added, multiple profiles could use the same ID with different casing.
    store.db.prepare('INSERT INTO enrollment_profiles (id, token_hash) VALUES (?, ?)').run(aliasId, digest(aliasSecret));
    const legacyKey = newTunnelKey();
    registryStore.add({ id: legacyId, name: 'Legacy lab', webHost: 'localhost', webPort: 443,
        browserPort: legacyBrowserPort, webTunnelPort: legacyWebPort, sshTunnelPort: legacySshPort,
        reportRelayPort: enrollmentPort, tunnelPublicKey: legacyKey, sshFingerprint: 'SHA256:' + 'D'.repeat(43),
        relayBinding: {}, revoked: false });
    store.db.prepare('INSERT INTO automatic_enrollment_devices (tunnel_public_key, gateway_id) VALUES (?, ?)')
        .run(legacyKey, legacyId);
    store.db.prepare('UPDATE automatic_enrollment SET token_hash = ?, access_tags = ? WHERE id = 1')
        .run(digest(globalSecret), JSON.stringify(['field', 'north']));
    const failRelay = path.join(directory, 'fail-relay');
    const bootstrap = `
        const fs = require('node:fs');
        const { PassThrough } = require('node:stream');
        const { Client, utils } = require('ssh2');
        const key = utils.parseKey(fs.readFileSync(${JSON.stringify(hostKey)}, 'utf8')).getPublicSSH();
        Client.prototype.connect = function(options) {
            if (!options.hostVerifier(key)) throw new Error('Test relay pin rejected');
            queueMicrotask(() => this.emit('ready'));
            return this;
        };
        Client.prototype.destroy = function() { return this; };
        Client.prototype.exec = function(_command, callback) {
            const stream = new PassThrough({ autoDestroy: false });
            stream.stderr = new PassThrough();
            stream.once('finish', () => {
                stream.stderr.end();
                stream.emit('close', fs.existsSync(${JSON.stringify(failRelay)}) ? 1 : 0);
            });
            callback(null, stream);
        };
        require(${JSON.stringify(path.join(root, 'server.js'))});
    `;
    child = spawn(process.execPath, ['-e', bootstrap], {
        cwd: root, env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: registry, PORTAL_PORT: String(port),
            GATEWAY_ENROLLMENT_DISABLED: '', GATEWAY_ENROLLMENT_CONFIG: '', GATEWAY_ADDRESS_PORT: '',
            GATEWAY_REGISTRATION_TOKEN: '', PORTAL_PUBLIC_ORIGIN: '', GATEWAY_PUBLIC_DOMAIN: ''
        }, stdio: ['ignore', 'pipe', 'pipe']
    });
    const setupToken = setupTokenFrom(child);
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    for (let attempt = 0; attempt < 100; attempt++) {
        if (child.exitCode !== null) throw new Error('Portal startup failed: ' + stderr);
        try {
            if ((await request(port, 'localhost:' + port, '/')).status === 200) break;
        } catch (error) {
            if (error.code !== 'ECONNREFUSED') throw error;
        }
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    const enroll = (route, secret, body) => new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1', servername: 'localhost', port: enrollmentPort, ca: fs.readFileSync(cert),
            path: '/api/enroll' + route, method: 'POST',
            headers: { Authorization: 'Bearer ' + secret, 'Content-Type': 'application/json' }
        }, res => {
            let body = '';
            res.on('data', chunk => { body += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, body }));
        });
        req.on('error', reject);
        req.end(JSON.stringify(body));
    });
    const legacyAddress = store.db.prepare('SELECT ip FROM gateway_addresses WHERE gateway_id = ?');
    assert.equal((await enroll('/lease', aliasSecret, { id: aliasId, interfaceIp: '192.168.10.82' })).status, 404);
    assert.equal((await enroll('/unregister', aliasSecret, { id: aliasId })).status, 404);
    assert.equal(legacyAddress.get(legacyId), undefined);
    assert.equal(registryStore.get(legacyId).revoked, false);
    assert.equal((await enroll('/lease', legacySecret, { id: legacyId, interfaceIp: '192.168.10.83' })).status, 204);
    assert.equal(legacyAddress.get(legacyId).ip, '192.168.10.83');
    const input = {
        id: 'automatic', tunnelPublicKey: publicKey,
        sshFingerprint: 'SHA256:' + 'A'.repeat(43), deviceSecret,
        identityMode: 'interface-mac', interfaceName: 'Mgmt', identityValue: '00:1C:7F:CB:F4:60'
    };
    const initial = await enroll('/automatic', globalSecret, input);
    assert.equal(initial.status, 201, initial.body);
    const id = initial.body.split('\n')[1];
    const record = () => store.db.prepare('SELECT * FROM gateways WHERE id = ?').get(id);
    const browserPort = record().browser_port;
    assert.deepEqual(JSON.parse(record().access_tags), ['field', 'north']);
    assert.deepEqual(registryStore.get(id).enrollmentTags, ['field', 'north']);
    const individualInput = { id: individualId, sshFingerprint: 'SHA256:' + 'I'.repeat(43), tunnelPublicKey: newTunnelKey() };
    fs.writeFileSync(failRelay, '');
    assert.equal((await enroll('', individualSecret, individualInput)).status, 502);
    assert.equal(registryStore.get(individualId).enrollmentPending, true);
    fs.unlinkSync(failRelay);
    assert.equal((await enroll('', individualSecret, individualInput)).status, 200);
    assert.deepEqual(registryStore.get(individualId).enrollmentTags, individualTags);
    const setup = await request(port, 'localhost:' + port, '/setup', {
        method: 'POST', headers: { Origin: 'http://localhost:' + port },
        body: new URLSearchParams({
            token: await setupToken, password: 'integration-test-password', confirmation: 'integration-test-password'
        }).toString()
    });
    assert.equal(setup.status, 303);
    const login = await request(port, 'localhost:' + port, '/login', {
        method: 'POST', headers: { Origin: 'http://localhost:' + port },
        body: 'username=admin&password=integration-test-password'
    });
    assert.equal(login.status, 303);
    const cookie = login.headers['set-cookie'][0].split(';')[0];
    const page = endpoint => request(port, 'localhost:' + port, endpoint, { headers: { Cookie: cookie } });
    const individualSearch = await page('/?q=' + encodeURIComponent('<PILOT>'));
    assert.match(individualSearch.body, /Page 1 of 1 · 1 gateways/);
    assert.match(individualSearch.body, />Individual lab<\/a>/);
    assert.match((await page('/gateway?id=' + individualId)).body, /<dt>Enrollment tags<\/dt><dd>individual &lt;pilot&gt;<\/dd>/);
    assert.match((await page('/gateway?id=' + legacyId)).body, /<dt>Enrollment tags<\/dt><dd><span class="muted">Not recorded<\/span><\/dd>/);
    assert.match((await page('/gateway?id=' + id)).body, /<dt>Enrollment tags<\/dt><dd>field, north<\/dd>/);
    const deleteAlias = await request(port, 'localhost:' + port, '/enrollment-profiles', {
        method: 'POST', headers: { Cookie: cookie, Origin: 'http://localhost:' + port },
        body: new URLSearchParams({ action: 'delete', id: aliasId }).toString()
    });
    assert.equal(deleteAlias.status, 303);
    const storedProfile = store.db.prepare('SELECT id FROM enrollment_profiles WHERE id = ?');
    assert.equal(storedProfile.get(aliasId), undefined);
    assert.equal(storedProfile.get(legacyId).id, legacyId);
    const launch = await request(port, 'localhost:' + port, '/web?id=' + id, {
        method: 'POST', headers: { Cookie: cookie, Origin: 'http://localhost:' + port }
    });
    assert.equal(launch.status, 303);
    const launchUrl = new URL(launch.headers.location);
    const gatewayAccess = await request(browserPort, launchUrl.host, launchUrl.pathname + launchUrl.search);
    assert.equal(gatewayAccess.status, 303);
    const oldGatewayCookie = gatewayAccess.headers['set-cookie'][0].split(';')[0];
    const address = store.db.prepare('SELECT ip FROM gateway_addresses WHERE gateway_id = ?');
    assert.equal(record().address_token_hash, null);
    assert.equal((await enroll('/lease', globalSecret, { id, interfaceIp: '192.168.10.82' })).status, 401);
    assert.equal((await enroll('/lease', deviceSecret, { id, interfaceIp: 'fe80::1%Mgmt' })).status, 400);
    assert.equal(address.get(id), undefined);
    assert.equal((await enroll('/lease', deviceSecret, { id, interfaceIp: '192.168.10.82' })).status, 204);
    assert.equal((await enroll('/lease', deviceSecret, { id })).status, 204);
    assert.equal(address.get(id).ip, '192.168.10.82');
    assert.equal((await enroll('/lease', deviceSecret, { id, interfaceIp: 'fd00::82' })).status, 204);
    assert.equal(address.get(id).ip, 'fd00::82');
    const addressSearch = await request(port, 'localhost:' + port, '/?q=fd00%3A%3A82', { headers: { Cookie: cookie } });
    assert.equal(addressSearch.status, 200);
    assert.match(addressSearch.body, /<td>fd00::82<\/td>/);

    const observedIpv4 = Date.now();
    const observedIpv6 = observedIpv4 - 11 * 60000;
    const ipv6 = '2001:4860:4860::8888';
    assert.equal((await enroll('/lease', deviceSecret, { id, publicIpv4: '8.8.8.8', publicIpv4ObservedAt: observedIpv4 })).status, 204);
    const mixed = await enroll('/lease', deviceSecret, { id, publicIpv4: '192.168.10.82', publicIpv4ObservedAt: observedIpv4 + 1,
        publicIpv6: ipv6, publicIpv6ObservedAt: observedIpv6, hostname: 'branch.example.net',
        interfaceIp: '192.168.10.84', webHttpsPort: 8443, tunnelWebPort: 443 });
    assert.equal(mixed.status, 409, 'an invalid public address does not suppress the HTTPS port change');
    assert.equal(record().public_ipv4, '8.8.8.8');
    assert.equal(record().hostname, 'branch.example.net');
    assert.equal(record().web_https_port, 8443);
    assert.equal(address.get(id).ip, '192.168.10.84');
    assert.equal((await enroll('/lease', deviceSecret, { id, publicIpv4: '1.1.1.1', publicIpv4ObservedAt: observedIpv4 + 120000,
        publicIpv6: '2001:4860:4860::8844', publicIpv6ObservedAt: observedIpv6 - 1 })).status, 204);
    assert.equal((await enroll('/lease', deviceSecret, { id, publicIpv4: '8.8.8.8',
        publicIpv6: ipv6, publicIpv6ObservedAt: observedIpv6 })).status, 204);

    const publicAddressSearch = await request(port, 'localhost:' + port, '/?q=branch.example.net', { headers: { Cookie: cookie } });
    assert.match(publicAddressSearch.body, /<td>8\.8\.8\.8<\/td><td>2001:4860:4860::8888 <span class="muted">\(last known\)<\/span><\/td>/);
    const reader = new ApiTokens(store.db).create('inventory reader', ['gateways'], 'admin', 30).secret;
    const inventory = async () => {
        const response = await request(port, 'localhost:' + port, '/api/gateways/' + id, {
            headers: { Authorization: 'Bearer ' + reader }
        });
        assert.equal(response.status, 200);
        return JSON.parse(response.body);
    };
    const publicAddresses = await inventory();
    assert.deepEqual(publicAddresses.accessTags, ['field', 'north']);
    assert.deepEqual(publicAddresses.enrollmentTags, ['field', 'north']);
    assert.equal(publicAddresses.publicIpv4ObservedAt, new Date(observedIpv4).toISOString());
    assert.equal(publicAddresses.publicIpv4Current, true);
    assert.equal(publicAddresses.publicIpv6ObservedAt, new Date(observedIpv6).toISOString());
    assert.equal(publicAddresses.publicIpv6Current, false);
    assert.equal((await enroll('/lease', deviceSecret, { id, publicIpv4: null })).status, 204);
    const disabledIpv4 = await inventory();
    assert.equal(disabledIpv4.publicIpv4, null);
    assert.equal(disabledIpv4.publicIpv4ObservedAt, null);
    assert.equal(disabledIpv4.publicIpv4Current, false);
    const editedTags = await request(port, 'localhost:' + port, '/gateway-access-tags?id=' + id, {
        method: 'POST', headers: { Cookie: cookie, Origin: 'http://localhost:' + port },
        body: new URLSearchParams({ accessTags: 'west' }).toString()
    });
    assert.equal(editedTags.status, 303);
    assert.deepEqual((await inventory()).accessTags, ['west']);
    assert.deepEqual((await inventory()).enrollmentTags, ['field', 'north']);

    fs.writeFileSync(failRelay, '');
    assert.equal((await enroll('/unregister', deviceSecret, { id })).status, 502);
    assert.equal((await enroll('/lease', deviceSecret, { id, interfaceIp: '192.168.10.83' })).status, 410);
    assert.equal((await enroll('', deviceSecret, { id, sshFingerprint: input.sshFingerprint, tunnelPublicKey: input.tunnelPublicKey })).status, 410);
    const cleanupFailure = await enroll('/automatic', globalSecret, input);
    assert.equal(cleanupFailure.status, 502);
    assert.match(cleanupFailure.body, /Relay key removal failed/);
    assert.equal(record().revoked, 1);
    assert.equal(record().relay_key_removal_pending, 1);
    fs.unlinkSync(failRelay);
    assert.equal((await enroll('/unregister', deviceSecret, { id })).status, 204);
    fs.writeFileSync(failRelay, '');
    const newCredential = { ...input, deviceSecret: renewedSecret };
    assert.equal((await enroll('/automatic', globalSecret, newCredential)).status, 409);
    const renewed = { ...newCredential, previousDeviceSecret: deviceSecret };
    assert.equal((await enroll('/automatic', globalSecret, renewed)).status, 502);
    assert.equal(record().revoked, 1);
    assert.equal(record().access_pending, 1);
    fs.unlinkSync(failRelay);
    assert.equal(launchUrl.hostname, loopbackFor(browserPort));
    const blocker = net.createServer().listen(browserPort, loopbackFor(browserPort));
    t.after(() => {
        if (blocker.listening) return new Promise(resolve => blocker.close(resolve));
    });
    await once(blocker, 'listening');
    assert.equal((await enroll('/automatic', globalSecret, renewed)).status, 409);
    assert.equal(record().revoked, 1);
    await new Promise(resolve => blocker.close(resolve));
    const restored = await enroll('/automatic', globalSecret, renewed);
    assert.equal(restored.status, 200, restored.body);
    assert.equal(restored.body.split('\n')[1], id);
    assert.equal(record().revoked, 0);
    assert.equal(record().access_pending, 0);
    assert.equal(record().enrollment_pending, 0);
    assert.equal(record().browser_port, browserPort);
    assert.equal((await request(browserPort, loopbackFor(browserPort) + ':' + browserPort, '/')).status, 403);
    assert.equal((await request(browserPort, launchUrl.host, '/', { headers: { Cookie: oldGatewayCookie } })).status, 403);
    assert.equal((await enroll('/lease', renewedSecret, { id })).status, 204);
    assert.equal((await enroll('/lease', deviceSecret, { id })).status, 401);
    assert.equal((await enroll('/unregister', renewedSecret, { id })).status, 204);
    store.db.prepare('UPDATE automatic_enrollment SET allow_reenrollment = 0 WHERE id = 1').run();
    assert.equal((await enroll('/automatic', globalSecret, renewed)).status, 410);
    const currentGlobal = 'd'.repeat(64);
    store.db.prepare('UPDATE automatic_enrollment SET allow_reenrollment = 1, token_hash = ?, access_tags = ? WHERE id = 1')
        .run(digest(currentGlobal), JSON.stringify(['replacement']));
    assert.equal((await enroll('/automatic', globalSecret, renewed)).status, 401);
    assert.equal((await enroll('/automatic', currentGlobal, renewed)).status, 200);
    assert.deepEqual(registryStore.get(id).accessTags, ['west']);
    assert.deepEqual(registryStore.get(id).enrollmentTags, ['field', 'north']);

    const tagRoute = '/automatic/access-tags';
    const tagRequest = { id, bundleSecret: currentGlobal };
    assert.equal((await enroll(tagRoute, renewedSecret, { ...tagRequest, accessTags: ['forged'] })).status, 400);
    assert.equal((await enroll(tagRoute, renewedSecret, { ...tagRequest, bundleSecret: globalSecret })).status, 401);
    assert.equal((await enroll(tagRoute, deviceSecret, tagRequest)).status, 401);
    assert.equal((await enroll(tagRoute, currentGlobal, tagRequest)).status, 401);
    assert.equal((await enroll(tagRoute, individualSecret, { ...tagRequest, id: individualId })).status, 404);
    store.db.prepare('UPDATE automatic_enrollment SET token_expires_at = ? WHERE id = 1').run(Date.now() - 1000);
    assert.equal((await enroll(tagRoute, renewedSecret, tagRequest)).status, 401);
    assert.deepEqual(registryStore.get(id).accessTags, ['west']);
    store.db.exec('UPDATE automatic_enrollment SET token_expires_at = NULL WHERE id = 1');
    assert.equal((await enroll(tagRoute, renewedSecret, tagRequest)).status, 204);
    assert.equal((await enroll(tagRoute, renewedSecret, tagRequest)).status, 204);
    assert.deepEqual(registryStore.get(id).accessTags, ['west', 'replacement']);
    assert.deepEqual(registryStore.get(id).enrollmentTags, ['field', 'north']);
    const changeLegacyBinding = store.db.prepare('UPDATE automatic_enrollment_devices SET tunnel_public_key = ? WHERE gateway_id = ?');
    changeLegacyBinding.run(newTunnelKey(), legacyId);
    assert.equal((await enroll(tagRoute, legacySecret, { ...tagRequest, id: legacyId })).status, 404);
    changeLegacyBinding.run(legacyKey, legacyId);
    assert.equal((await enroll(tagRoute, legacySecret, { ...tagRequest, id: legacyId })).status, 204);
    assert.equal(registryStore.get(legacyId).enrollmentTags, null);
    const accessTagMatches = await page('/?q=REPLACEMENT');
    assert.match(accessTagMatches.body, /Page 1 of 1 · 2 gateways/);
    assert.ok(accessTagMatches.body.includes('href="/gateway?id=' + id + '"'));
    assert.ok(accessTagMatches.body.includes('href="/gateway?id=' + legacyId + '"'));
    const enrollmentTagMatches = await page('/?q=FIELD');
    assert.match(enrollmentTagMatches.body, /Page 1 of 1 · 1 gateways/);
    assert.ok(enrollmentTagMatches.body.includes('href="/gateway?id=' + id + '"'));
    const searchInventory = async query => {
        const response = await request(port, 'localhost:' + port, '/api/gateways?q=' + encodeURIComponent(query), {
            headers: { Authorization: 'Bearer ' + reader }
        });
        assert.equal(response.status, 200);
        return JSON.parse(response.body).gateways.map(gateway => gateway.id).sort();
    };
    assert.deepEqual(await searchInventory('FIELD'), [id]);
    assert.deepEqual(await searchInventory('REPLACEMENT'), [id, legacyId].sort());
    assert.match((await page('/gateway?id=' + legacyId)).body, /name="accessTags" value="replacement"/);
    assert.match((await page('/gateway?id=' + id)).body, /name="accessTags" value="west, replacement"/);
    const removedTag = await request(port, 'localhost:' + port, '/gateway-access-tags?id=' + id, {
        method: 'POST', headers: { Cookie: cookie, Origin: 'http://localhost:' + port },
        body: new URLSearchParams({ accessTags: 'west' }).toString()
    });
    assert.equal(removedTag.status, 303);
    assert.equal((await enroll('/lease', renewedSecret, { id })).status, 204);
    assert.deepEqual(registryStore.get(id).accessTags, ['west']);
});

test('a gateway that lost its key re-enrolls under its ID, and status and alerts report it', { timeout: 30000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-rekey-test-'));
    const store = openDatabase(directory);
    let child;
    const hook = http.createServer((req, res) => {
        let body = '';
        req.on('data', chunk => { body += chunk; });
        req.on('end', () => {
            received.push({ authorization: req.headers.authorization, body: JSON.parse(body) });
            res.end();
        });
    });
    const received = [];
    t.after(async () => {
        if (child && child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        await new Promise(resolve => hook.close(resolve));
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const ports = [];
    for (let index = 0; index < 4; index++) {
        const probe = net.createServer();
        ports.push(await listen(probe));
        await new Promise(resolve => probe.close(resolve));
    }
    const [port, enrollmentPort, apiPort, browserStart] = ports;
    const hostKey = path.join(directory, 'relay.pub');
    fs.writeFileSync(hostKey, fs.readFileSync(require.resolve('ssh2/test/fixtures/keyParser/openssh_new_ed25519.pub'), 'utf8')
        .trim().split(/\s+/).slice(0, 2).join(' '));
    await saveSettings(store, {
        listenHost: '127.0.0.1', port: enrollmentPort, tlsCertFile: cert, tlsKeyFile: key,
        relay: { platform: 'Linux', target: 'tunnel@localhost', password: 'test-password', hostPublicKeyFile: hostKey },
        automatic: {
            enabled: true, allowReenrollment: false, identityMode: 'interface-mac', interfaceName: 'Mgmt',
            portStart: Math.min(browserStart, 65530), portEnd: 65535, webHost: 'localhost', webPort: 443
        }
    });
    new GatewayRegistry(store.db).initialize(path.join(directory, 'missing.json'), () => {});
    const globalSecret = 'a'.repeat(64);
    store.db.prepare('UPDATE automatic_enrollment SET token_hash = ? WHERE id = 1')
        .run(createHash('sha256').update(globalSecret).digest('hex'));
    const tokens = new ApiTokens(store.db);
    const statusToken = tokens.create('status-reader', ['status'], 'admin', 30).secret;
    const registerToken = tokens.create('register-only', ['register'], 'admin', 30).secret;
    const hookPort = await listen(hook);
    await new Alerts(store).save({ tunnelDownMinutes: 5, webhook: { url: 'http://127.0.0.1:' + hookPort + '/alerts', events: 'tunnel' } },
        { webhookToken: 'hook-secret' });
    assert.doesNotMatch(Buffer.from(store.db.prepare('SELECT webhook_token FROM alert_settings').get().webhook_token).toString('latin1'), /hook-secret/);
    // The fake relay records every authorized_keys update: install or remove, and the key line.
    const relayLog = path.join(directory, 'relay.log');
    const bootstrap = `
        const fs = require('node:fs');
        const { PassThrough } = require('node:stream');
        const { Client, utils } = require('ssh2');
        const key = utils.parseKey(fs.readFileSync(${JSON.stringify(hostKey)}, 'utf8')).getPublicSSH();
        Client.prototype.connect = function(options) {
            if (!options.hostVerifier(key)) throw new Error('Test relay pin rejected');
            queueMicrotask(() => this.emit('ready'));
            return this;
        };
        Client.prototype.destroy = function() { return this; };
        Client.prototype.exec = function(_command, callback) {
            const stream = new PassThrough({ autoDestroy: false });
            stream.stderr = new PassThrough();
            let script = '';
            stream.on('data', chunk => { script += chunk; });
            stream.once('finish', () => {
                const install = /install=(true|false)/.exec(script)[1];
                const entry = Buffer.from(/printf '%s' '([A-Za-z0-9+\\/=]+)' \\| base64 -d/.exec(script)[1], 'base64').toString();
                fs.appendFileSync(${JSON.stringify(relayLog)}, install + ' ' + /ssh-ed25519 (\\S+)/.exec(entry)[1] + '\\n');
                stream.stderr.end();
                stream.emit('close', 0);
            });
            callback(null, stream);
        };
        require(${JSON.stringify(path.join(root, 'server.js'))});
    `;
    child = spawn(process.execPath, ['-e', bootstrap], {
        cwd: root, env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: path.join(directory, 'missing.json'),
            PORTAL_PORT: String(port), GATEWAY_API_PORT: String(apiPort), GATEWAY_ENROLLMENT_DISABLED: '',
            GATEWAY_ENROLLMENT_CONFIG: '', GATEWAY_ADDRESS_PORT: '', GATEWAY_REGISTRATION_TOKEN: '',
            PORTAL_PUBLIC_ORIGIN: '', GATEWAY_PUBLIC_DOMAIN: ''
        }, stdio: ['ignore', 'pipe', 'pipe']
    });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    for (let attempt = 0; ; attempt++) {
        if (child.exitCode !== null || attempt > 200) throw new Error('Portal startup failed: ' + stderr);
        try {
            if ((await request(apiPort, '127.0.0.1:' + apiPort, '/api/gateways/status')).status === 401) break;
        } catch (error) {
            if (error.code !== 'ECONNREFUSED') throw error;
        }
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    const enroll = (route, secret, body) => new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1', servername: 'localhost', port: enrollmentPort, ca: fs.readFileSync(cert),
            path: '/api/enroll' + route, method: 'POST',
            headers: { Authorization: 'Bearer ' + secret, 'Content-Type': 'application/json' }
        }, res => {
            let body = '';
            res.on('data', chunk => { body += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, body }));
        });
        req.on('error', reject);
        req.end(JSON.stringify(body));
    });
    const original = {
        id: 'automatic', tunnelPublicKey: newTunnelKey(), sshFingerprint: 'SHA256:' + 'R'.repeat(43), deviceSecret: 'b'.repeat(64),
        identityMode: 'interface-mac', interfaceName: 'Mgmt', identityValue: '00:1C:7F:CB:F4:60'
    };
    const first = await enroll('/automatic', globalSecret, original);
    assert.equal(first.status, 201, first.body);
    const id = first.body.split('\n')[1];
    assert.deepEqual(new GatewayRegistry(store.db).get(id).enrollmentTags, []);
    // The gateway has not leased and its tunnel is down (offline).
    const recreated = { ...original, tunnelPublicKey: newTunnelKey(), deviceSecret: 'c'.repeat(64) };
    const denied = await enroll('/automatic', globalSecret, recreated);
    assert.equal(denied.status, 403, denied.body);
    assert.match(denied.body, /requires the existing device credential/);
    const keyOf = input => input.tunnelPublicKey.split(' ')[1];
    assert.deepEqual(fs.readFileSync(relayLog, 'utf8').trim().split('\n'), ['true ' + keyOf(original)]);
    assert.equal(store.db.prepare('SELECT tunnel_public_key FROM gateways WHERE id = ?').get(id).tunnel_public_key,
        original.tunnelPublicKey);
    const second = await enroll('/automatic', globalSecret, { ...recreated, previousDeviceSecret: original.deviceSecret });
    assert.equal(second.status, 200, second.body);
    assert.equal(second.body.split('\n')[1], id);
    assert.deepEqual(fs.readFileSync(relayLog, 'utf8').trim().split('\n'),
        ['true ' + keyOf(original), 'false ' + keyOf(original), 'true ' + keyOf(recreated)]);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM gateways').get().count, 1);
    assert.equal((await enroll('/lease', original.deviceSecret, { id })).status, 401);
    assert.equal((await enroll('/lease', recreated.deviceSecret, { id })).status, 204);
    // Online now: another new key for the same device is refused instead of creating a duplicate.
    const third = await enroll('/automatic', globalSecret, { ...recreated, tunnelPublicKey: newTunnelKey() });
    assert.equal(third.status, 409);
    assert.match(third.body, /still connected with its previous key/);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM gateways').get().count, 1);

    const statusRequest = token => request(apiPort, '127.0.0.1:' + apiPort, '/api/gateways/status',
        { headers: token ? { Authorization: 'Bearer ' + token } : {} });
    assert.equal((await statusRequest()).status, 401);
    assert.equal((await statusRequest(registerToken)).status, 401);
    const status = await statusRequest(statusToken);
    assert.equal(status.status, 200);
    const [gateway] = JSON.parse(status.body).gateways;
    assert.equal(gateway.id, id);
    assert.equal(gateway.state, 'enrolled');
    assert.equal(gateway.enrollment.outcome, 'gateway_rekeyed');
    assert.equal(gateway.connectorOnline, true);
    assert.ok(Date.now() - Date.parse(gateway.lastLeaseAt) < 60000);

    for (let attempt = 0; attempt < 100 && !received.some(entry => entry.body.event === 'gateway_rekeyed'); attempt++) {
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    const alert = received.find(entry => entry.body.event === 'gateway_rekeyed');
    assert.ok(alert, 'the key replacement is sent as a tunnel alert');
    assert.equal(alert.authorization, 'Bearer hook-secret');
    assert.equal(alert.body.gatewayId, id);
    assert.equal(alert.body.severity, 'warning');
    // "Tunnel alerts only" leaves other audit events out.
    assert.ok(!received.some(entry => entry.body.event === 'gateway_enrolled'));
});

test('the gateway table offers cleanup of older registrations and removal of unregistered gateways', { timeout: 30000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-cleanup-test-'));
    let child;
    t.after(async () => {
        if (child && child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const probe = net.createServer();
    const port = await listen(probe);
    const apiProbe = net.createServer();
    const apiPort = await listen(apiProbe);
    await new Promise(resolve => apiProbe.close(resolve));
    await new Promise(resolve => probe.close(resolve));
    // One device enrolled three times (same SSH host key and base ID), plus an unrelated gateway with the same key.
    const fingerprint = 'SHA256:' + 'C'.repeat(43);
    const seed = openDatabase(directory);
    const registry = new GatewayRegistry(seed.db);
    registry.initialize(path.join(directory, 'missing.json'), () => {});
    const entries = [['gw7FCBF460', 21000, { revoked: true }], ['gw7FCBF460-a4a0c450', 21003, {}],
        ['gw7FCBF460-591ea1e4', 21006, {}], ['lab', 21009, {}]];
    for (const [id, base, extra] of entries) {
        const profile = { name: id, webHost: 'localhost', webPort: 443, browserPort: base, webTunnelPort: base + 1,
            sshTunnelPort: base + 2, reportRelayPort: 18082 };
        saveProfile(seed.db, id, { ...profile, tokenHash: createHash('sha256').update(id).digest('hex') });
        seed.db.prepare('INSERT INTO automatic_enrollment_devices (tunnel_public_key, gateway_id) VALUES (?, ?)').run('key-' + id, id);
        const { reportRelayPort: _relayPort, ...record } = profile;
        registry.add({ id, ...record, sshFingerprint: fingerprint, ...extra });
    }
    seed.db.prepare('INSERT INTO gateway_status (id, enrollment_event, enrollment_at) VALUES (?, ?, ?)')
        .run('gw7FCBF460-591ea1e4', 'gateway_rekeyed', Date.now());
    const unregisterToken = new ApiTokens(seed.db).create('cleanup test', ['unregister'], 'admin', 1).secret;
    seed.db.close();
    child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: directory, env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: path.join(directory, 'missing.json'),
            PORTAL_PORT: String(port), GATEWAY_ADDRESS_PORT: '', GATEWAY_ENROLLMENT_DISABLED: 'true', GATEWAY_API_PORT: String(apiPort),
            GATEWAY_REGISTRATION_TOKEN: '', PORTAL_PUBLIC_ORIGIN: portalOrigin,
            GATEWAY_PUBLIC_DOMAIN: 'gateways.example.com', GATEWAY_PUBLIC_HOSTS_FILE: ''
        }, stdio: ['ignore', 'pipe', 'pipe']
    });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    const setupToken = setupTokenFrom(child);
    setupToken.catch(() => undefined);
    for (let attempt = 0; ; attempt++) {
        if (child.exitCode !== null || attempt > 200) throw new Error('Cleanup fixture failed to start: ' + stderr);
        try {
            if ((await request(port, portalHost, '/')).status === 200) break;
        } catch (error) {
            if (error.code !== 'ECONNREFUSED') throw error;
        }
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    const post = (url, values, cookie) => request(port, portalHost, url, {
        method: 'POST', headers: { Origin: portalOrigin, ...(cookie ? { Cookie: cookie } : {}) },
        body: new URLSearchParams(values).toString()
    });
    assert.equal((await post('/setup', { token: await setupToken, password: 'cleanup-password', confirmation: 'cleanup-password' })).status, 303);
    const cookie = (await post('/login', { username: 'admin', password: 'cleanup-password' })).headers['set-cookie'][0].split(';')[0];
    const get = url => request(port, portalHost, url, { headers: { Cookie: cookie } });
    assert.match(stderr, /Remote gateway web access disabled/);
    assert.equal((await get('/ssh?id=lab')).status, 200);
    assert.equal((await post('/web?id=lab', {}, cookie)).status, 503);
    assert.equal((await request(port, portalHost + ':21009', '/')).status, 421);

    for (const route of ['/gateway-remove?id=missing', '/gateway-cleanup?id=%2F']) {
        const missing = await get(route);
        assert.equal(missing.status, 404);
        assert.match(missing.body, /Not found/);
    }
    const list = (await get('/')).body;
    assert.equal((list.match(/Clean up \d+ older/g) || []).length, 1);
    const cleanupRow = list.split('<tr>').find(row => row.includes('Manage gw7FCBF460-591ea1e4"'));
    assert.ok(cleanupRow);
    const [, labelCell] = cleanupRow.split('</td>');
    assert.match(labelCell, /^<td class="gateway-label">/);
    assert.match(labelCell, /Clean up 2 older/);
    assert.match((await get('/gateway?id=gw7FCBF460-591ea1e4')).body, /2 older registrations[^]*Clean them up/);
    // Removal needs an unregistered gateway.
    assert.equal((await post('/gateway-remove?id=lab', {}, cookie)).status, 409);
    const cleaned = await post('/gateway-cleanup?id=gw7FCBF460-591ea1e4', {}, cookie);
    assert.equal(cleaned.status, 303);
    assert.equal(cleaned.headers.location, '/gateway?id=gw7FCBF460-591ea1e4&cleaned=1');
    assert.doesNotMatch((await get('/')).body, /Clean up \d+ older/);
    // Unregister, then remove from Enrollment → Individual tokens.
    assert.equal((await post('/unregister?id=lab', {}, cookie)).status, 303);
    const removed = await post('/gateway-remove?id=lab&from=tokens', {}, cookie);
    assert.equal(removed.status, 303);
    assert.equal(removed.headers.location, '/enrollment-tokens');

    const unregistered = await request(apiPort, 'localhost:' + apiPort, '/api/gateways/gw7FCBF460-591ea1e4', {
        method: 'DELETE', headers: { Authorization: 'Bearer ' + unregisterToken }
    });
    assert.equal(unregistered.status, 204, unregistered.body);

    const check = openDatabase(directory);
    try {
        const ids = table => check.db.prepare('SELECT * FROM ' + table).all().map(row => row.gateway_id || row.id).sort();
        assert.deepEqual(ids('gateways'), ['gw7FCBF460-591ea1e4']);
        assert.deepEqual(ids('enrollment_profiles'), ['gw7FCBF460-591ea1e4']);
        assert.deepEqual(ids('automatic_enrollment_devices'), ['gw7FCBF460-591ea1e4']);
        assert.deepEqual([...new Set(ids('gateway_ports'))], ['gw7FCBF460-591ea1e4']);
        const events = check.db.prepare("SELECT event, gateway_id FROM audit_log WHERE event IN ('gateway_removed', 'gateway_unregistered') ORDER BY id").all()
            .map(row => row.event + ' ' + row.gateway_id);
        assert.deepEqual(events, ['gateway_removed gw7FCBF460', 'gateway_unregistered gw7FCBF460-a4a0c450',
            'gateway_removed gw7FCBF460-a4a0c450', 'gateway_unregistered lab', 'gateway_removed lab',
            'gateway_unregistered gw7FCBF460-591ea1e4']);
    } finally {
        check.db.close();
    }
});

test('the management API covers the administrator pages with scoped tokens and audits every change', { timeout: 30000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-management-api-test-'));
    let child;
    t.after(async () => {
        if (child && child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const ports = [];
    for (let index = 0; index < 2; index++) {
        const probe = net.createServer();
        ports.push(await listen(probe));
        await new Promise(resolve => probe.close(resolve));
    }
    const [port, apiPort] = ports;
    const hostKey = path.join(directory, 'relay.pub');
    fs.copyFileSync(require.resolve('ssh2/test/fixtures/keyParser/openssh_new_ed25519.pub'), hostKey);
    const seed = openDatabase(directory);
    await saveSettings(seed, {
        listenHost: '127.0.0.1', port: 18443, tlsCertFile: cert, tlsKeyFile: key,
        relay: { platform: 'Linux', target: 'tunnel@localhost', password: 'test-password', hostPublicKeyFile: hostKey }
    });
    const registry = new GatewayRegistry(seed.db);
    registry.initialize(path.join(directory, 'missing.json'), () => {});
    for (const [id, base] of [['lab', 22000], ['branch', 22003]]) {
        registry.add({ id, name: id + ' gateway', webHost: 'localhost', webPort: 443, browserPort: base, webTunnelPort: base + 1,
            sshTunnelPort: base + 2, sshFingerprint: 'SHA256:' + 'D'.repeat(43) });
    }
    const tokens = new ApiTokens(seed.db);
    const managementScopes = ['unregister', 'gateways', 'profiles', 'enrollment', 'alerts', 'audit', 'tokens', 'users'];
    const manager = tokens.create('manager', managementScopes, 'admin', 30).secret;
    const statusOnly = tokens.create('monitor', ['status'], 'admin', 30).secret;
    const bundleReader = tokens.create('bundle-reader', ['bundles'], 'admin', 30).secret;
    const legacyToken = 'f'.repeat(64);
    const bundleDirectory = path.join(directory, 'enrollments');
    const bundleSecret = 'e'.repeat(64);
    const filename = 'depot-enroll.sh';
    fs.mkdirSync(bundleDirectory, { mode: 0o700 });
    const individual = await prepareEnrollmentBundle({}, 'depot', bundleSecret, filename, 'https://enroll.example.test', bundleDirectory);
    individual.save();
    const automaticBundle = await prepareEnrollmentBundle({}, 'automatic', 'd'.repeat(64), 'fleet-enroll.sh',
        'https://enroll.example.test', bundleDirectory, undefined, { identity_mode: 'interface-mac', interface_name: 'Mgmt' });
    automaticBundle.save();
    seed.db.close();
    child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: directory, env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: path.join(directory, 'missing.json'),
            PORTAL_PORT: String(port), GATEWAY_ADDRESS_PORT: '', GATEWAY_ENROLLMENT_DISABLED: 'true', GATEWAY_API_PORT: String(apiPort),
            GATEWAY_REGISTRATION_TOKEN: legacyToken, PORTAL_PUBLIC_ORIGIN: portalOrigin, GATEWAY_PUBLIC_DOMAIN: '', GATEWAY_PUBLIC_HOSTS_FILE: ''
        }, stdio: ['ignore', 'pipe', 'pipe']
    });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    const api = async (method, url, body, bearer = manager, headers = {}) => {
        const response = await request(apiPort, 'localhost:' + apiPort, url, {
            method, body: body === undefined ? undefined : JSON.stringify(body),
            headers: { Authorization: 'Bearer ' + bearer, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers }
        });
        return { ...response, json: response.body ? JSON.parse(response.body) : undefined };
    };
    for (let attempt = 0; ; attempt++) {
        if (child.exitCode !== null || attempt > 200) throw new Error('Management API fixture failed to start: ' + stderr);
        try {
            if ((await api('GET', '/api/gateways')).status === 200) break;
        } catch (error) {
            if (error.code !== 'ECONNREFUSED') throw error;
        }
        await new Promise(resolve => setTimeout(resolve, 50));
    }

    // Each area needs its own scope, and browsers or form posts are refused.
    for (const url of ['/api/gateways', '/api/enrollment/profiles', '/api/enrollment/settings', '/api/alerts', '/api/audit', '/api/tokens', '/api/users']) {
        assert.equal((await api('GET', url, undefined, statusOnly)).status, 401, url);
    }
    assert.equal((await api('GET', '/api/gateways/status', undefined, statusOnly)).status, 200);
    assert.equal((await api('PATCH', '/api/gateways/lab', { label: 'Lab' }, manager, { Origin: portalOrigin })).status, 400);
    const wrongMethod = await api('PUT', '/api/gateways/lab', { label: 'Lab' });
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.allow, 'GET, PATCH, DELETE');

    // Saved individual bundles require the dedicated scope and stay on the loopback API.
    const bundleApi = '/api/enrollment/bundles/';
    assert.equal((await api('GET', bundleApi + filename)).status, 401);
    assert.equal((await api('GET', bundleApi + filename, undefined, legacyToken)).status, 401);
    assert.equal((await api('POST', '/api/tokens', { name: 'legacy-bundle-reader', scopes: ['bundles'], validityDays: 1 }, legacyToken)).status, 403);
    const download = await api('GET', bundleApi + filename, undefined, bundleReader);
    assert.equal(download.status, 200);
    assert.equal(download.headers['cache-control'], 'no-store');
    assert.equal(download.json.filename, filename);
    assert.equal(download.json.encoding, 'base64');
    assert.deepEqual(Buffer.from(download.json.content, 'base64'), fs.readFileSync(path.join(bundleDirectory, filename)));
    assert.equal((await request(port, portalHost, bundleApi + filename, { headers: { Authorization: 'Bearer ' + bundleReader } })).status, 404);
    const downloads = await api('GET', '/api/audit?actor=api-token:bundle-reader');
    assert.equal(downloads.json.entries[0].event, 'enrollment_bundle_downloaded');
    assert.equal(downloads.json.entries[0].gatewayId, 'depot');
    assert.equal(downloads.json.entries[0].detail, filename);
    assert.ok(!downloads.body.includes(bundleSecret));

    fs.writeFileSync(path.join(bundleDirectory, 'invalid-enroll.sh'), '#!/bin/sh\n');
    fs.writeFileSync(path.join(bundleDirectory, 'oversize-enroll.sh'), Buffer.alloc(512 * 1024 + 1));
    fs.linkSync(path.join(bundleDirectory, filename), path.join(bundleDirectory, 'linked-enroll.sh'));
    assert.equal((await api('GET', bundleApi + 'linked-enroll.sh', undefined, bundleReader)).status, 404);
    fs.unlinkSync(path.join(bundleDirectory, 'linked-enroll.sh'));
    if (process.platform !== 'win32') {
        fs.symlinkSync(filename, path.join(bundleDirectory, 'symlink-enroll.sh'));
        assert.equal((await api('GET', bundleApi + 'symlink-enroll.sh', undefined, bundleReader)).status, 404);
        const moved = bundleDirectory + '-moved';
        fs.renameSync(bundleDirectory, moved);
        fs.symlinkSync(moved, bundleDirectory, 'dir');
        assert.equal((await api('GET', bundleApi + filename, undefined, bundleReader)).status, 404);
        fs.unlinkSync(bundleDirectory);
        fs.renameSync(moved, bundleDirectory);
    }
    for (const name of ['fleet-enroll.sh', 'missing-enroll.sh', 'invalid-enroll.sh', 'oversize-enroll.sh', '..%2F' + filename]) {
        assert.equal((await api('GET', bundleApi + name, undefined, bundleReader)).status, 404, name);
    }

    // Gateways: list, search, details, label, unregister and removal.
    const listed = await api('GET', '/api/gateways?q=bran');
    assert.deepEqual(listed.json.gateways.map(gateway => gateway.id), ['branch']);
    assert.equal(listed.json.gateways[0].enrollmentTags, null);
    assert.equal(listed.json.total, 1);
    assert.equal((await api('PATCH', '/api/gateways/lab', { label: 'Lab North', name: 'x' })).status, 400);
    const labelled = await api('PATCH', '/api/gateways/lab', { label: 'Lab North', accessTags: ['north', 'lab'] });
    assert.equal(labelled.status, 200, labelled.body);
    assert.equal(labelled.json.label, 'Lab North');
    assert.equal(labelled.json.name, 'lab gateway');
    assert.deepEqual(labelled.json.accessTags, ['north', 'lab']);
    assert.equal(labelled.json.enrollmentTags, null);
    assert.equal((await api('PATCH', '/api/gateways/lab', { label: 'Ignored', accessTags: 'north' })).status, 400);
    assert.equal((await api('PATCH', '/api/gateways/lab', { enrollmentTags: ['forged'] })).status, 400);
    assert.equal((await api('GET', '/api/gateways/lab')).json.label, 'Lab North');
    assert.equal((await api('POST', '/api/gateways/lab/remove')).status, 409, 'removal needs an unregistered gateway');
    assert.equal((await api('DELETE', '/api/gateways/LAB')).status, 204);
    assert.equal((await api('GET', '/api/gateways/lab')).json.state, 'unregistered');
    assert.equal((await api('POST', '/api/gateways/lab/remove')).status, 204);
    assert.equal((await api('GET', '/api/gateways/lab')).status, 404);

    // Enrollment profiles: create, update, conflict, delete.
    const profile = { name: 'Depot', webHost: 'Depot.Example.com', webPort: 443, browserPort: 23000, webTunnelPort: 23001,
        sshTunnelPort: 23002, reportRelayPort: 18082 };
    const createdProfile = await api('PUT', '/api/enrollment/profiles/depot', { ...profile, accessTags: ['depot', 'field'] });
    assert.equal(createdProfile.status, 201, createdProfile.body);
    assert.equal(createdProfile.json.webHost, 'depot.example.com');
    assert.deepEqual(createdProfile.json.accessTags, ['depot', 'field']);
    const updatedProfile = await api('PUT', '/api/enrollment/profiles/depot', { ...profile, name: 'Depot 2' });
    assert.equal(updatedProfile.json.name, 'Depot 2');
    assert.deepEqual(updatedProfile.json.accessTags, ['depot', 'field']);
    const caseConflict = await api('PUT', '/api/enrollment/profiles/DEPOT', { ...profile, browserPort: 23003,
        webTunnelPort: 23004, sshTunnelPort: 23005 });
    assert.equal(caseConflict.status, 409);
    assert.match(caseConflict.json.error, /unique regardless of case/);
    assert.equal((await api('PUT', '/api/enrollment/profiles/other', { ...profile, webTunnelPort: 22004 })).status, 409);
    assert.equal((await api('PUT', '/api/enrollment/profiles/other', { ...profile, browserPort: '23010' })).status, 400);
    assert.deepEqual((await api('GET', '/api/enrollment/profiles')).json.profiles.map(entry => entry.id), ['depot']);
    assert.equal((await api('POST', '/api/gateways/depot/remove')).status, 404, 'profiles are deleted with the profiles scope');
    assert.equal((await api('DELETE', '/api/enrollment/profiles/depot')).status, 204);

    // Enrollment settings: partial update keeps the saved listener and relay settings.
    const enrollmentSettings = await api('GET', '/api/enrollment/settings');
    assert.equal(enrollmentSettings.json.port, 18443);
    assert.equal(enrollmentSettings.json.relay.password, undefined);
    const automatic = await api('PATCH', '/api/enrollment/settings',
        { automatic: { enabled: true, interfaceName: 'Mgmt', portStart: 30000, portEnd: 30100 } });
    assert.equal(automatic.status, 200, automatic.body);
    assert.equal(automatic.json.automatic.enabled, true);
    assert.equal(automatic.json.automatic.interfaceName, 'Mgmt');
    assert.equal(automatic.json.tlsCertFile, cert);
    assert.equal((await api('PATCH', '/api/enrollment/settings', { port: port })).status, 400, 'the portal port is refused');
    assert.equal((await api('POST', '/api/enrollment/automatic/revoke')).status, 204);

    // Alerts: secrets are write-only and can be cleared with null.
    const alertUpdate = await api('PATCH', '/api/alerts', { tunnelDownMinutes: 5,
        webhook: { url: 'https://hooks.example.com/gateway', events: 'tunnel', token: 'webhook-secret-value' } });
    assert.equal(alertUpdate.status, 200, alertUpdate.body);
    assert.equal(alertUpdate.json.tunnelDownMinutes, 5);
    assert.equal(alertUpdate.json.webhook.tokenSet, true);
    assert.doesNotMatch(alertUpdate.body, /webhook-secret-value/);
    assert.equal((await api('PATCH', '/api/alerts', { syslog: { protocol: 'smoke-signal' } })).status, 400);
    assert.equal((await api('PATCH', '/api/alerts', { webhook: { url: 'https://collector.example.net/' } })).status, 400,
        'a stored token is never sent to a new webhook URL');
    const cleared = await api('PATCH', '/api/alerts', { webhook: { token: null } });
    assert.equal(cleared.json.webhook.tokenSet, false);
    assert.equal(cleared.json.webhook.url, 'https://hooks.example.com/gateway');

    // Tokens: a token cannot grant scopes it lacks or outlive itself.
    assert.equal((await api('POST', '/api/tokens', { name: 'escalate', scopes: ['register'], validityDays: 7 })).status, 403);
    assert.equal((await api('POST', '/api/tokens', { name: 'long', scopes: ['audit'], validityDays: 90 })).status, 403);
    const delegated = await api('POST', '/api/tokens', { name: 'auditor', scopes: ['audit'], validityDays: 7 });
    assert.equal(delegated.status, 201, delegated.body);
    assert.match(delegated.json.token, /^gwa_[0-9a-f]{64}$/);
    assert.equal(delegated.json.createdBy, 'api-token:manager');
    assert.equal((await api('GET', '/api/audit', undefined, delegated.json.token)).status, 200);
    assert.doesNotMatch((await api('GET', '/api/tokens')).body, /gwa_/);
    assert.equal((await api('DELETE', '/api/tokens/' + delegated.json.id)).status, 204);
    assert.equal((await api('GET', '/api/audit', undefined, delegated.json.token)).status, 401);

    // Users: created users can sign in; the last enabled administrator is protected.
    const createdUser = await api('POST', '/api/users', { username: 'Alice', password: 'alice-password-1', role: 'admin' });
    assert.equal(createdUser.status, 201, createdUser.body);
    assert.deepEqual(createdUser.json, { username: 'alice', role: 'admin', effectiveRole: 'admin', enabled: true,
        mfa: false, accessTags: [], groups: [] });
    assert.equal((await api('PATCH', '/api/users/alice', { enabled: false })).status, 409);
    assert.equal((await api('PATCH', '/api/users/alice', { role: 'operator', enabled: false, accessTags: ['blocked'] })).status, 409);
    assert.deepEqual((await api('GET', '/api/users/alice')).json, createdUser.json);
    assert.equal((await api('POST', '/api/users', { username: 'bob', password: 'bob-password-12', role: 'operator' })).status, 201);
    assert.equal((await api('PATCH', '/api/users/bob', { role: 'viewer' })).status, 400);
    const operator = await api('PATCH', '/api/users/bob', { role: 'operator', accessTags: ['north', 'depot'] });
    assert.equal(operator.json.effectiveRole, 'operator');
    assert.deepEqual(operator.json.accessTags, ['north', 'depot']);
    assert.equal((await api('PATCH', '/api/users/bob', { role: 'admin' })).json.role, 'admin');
    assert.equal((await api('PATCH', '/api/users/bob', { enabled: false })).json.enabled, false);
    assert.equal((await api('PUT', '/api/users/alice/password', { password: 'short' })).status, 400);
    assert.equal((await api('PUT', '/api/users/alice/password', { password: 'alice-password-2' })).status, 204);
    assert.equal((await api('DELETE', '/api/users/alice/sessions')).status, 204);
    const login = await request(port, portalHost, '/login', { method: 'POST', headers: { Origin: portalOrigin },
        body: new URLSearchParams({ username: 'alice', password: 'alice-password-2' }).toString() });
    assert.equal(login.status, 303);
    assert.equal((await api('DELETE', '/api/users/bob')).status, 204);
    assert.deepEqual((await api('GET', '/api/users')).json.users.map(user => user.username), ['alice']);

    // Every change is in the audit log with the token as actor.
    const entries = (await api('GET', '/api/audit?actor=api-token:manager')).json.entries.map(entry => entry.event);
    for (const event of ['gateway_label_changed', 'gateway_access_tags_changed', 'gateway_unregistered', 'gateway_removed', 'enrollment_profile_saved',
        'enrollment_profile_deleted', 'enrollment_settings_changed', 'automatic_enrollment_bundle_revoked', 'alert_settings_changed',
        'api_token_created', 'api_token_revoked', 'portal_user_create', 'portal_user_role', 'portal_user_access_tags', 'portal_user_disable',
        'portal_user_reset', 'portal_user_signout', 'portal_user_delete']) {
        assert.ok(entries.includes(event), event);
    }
});

test('remote portal handles 10,000 registrations and 100 parallel SSH and HTTPS sessions', { timeout: 120000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-access-test-'));
    const registry = path.join(directory, 'gateways.json');
    const configFile = path.join(directory, 'enrollment.json');
    const hostKeyFile = path.join(directory, 'relay.pub');
    const servers = [];
    const terminals = [];
    const frontSockets = new Set();
    const tunnelSockets = new Set();
    let child;
    t.after(async () => {
        for (const ws of terminals) ws.terminate();
        for (const socket of frontSockets) socket.destroy();
        for (const socket of tunnelSockets) socket.destroy();
        if (child && child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        const remaining = new Set(servers.map((_, index) => index));
        const closing = Promise.all(servers.map((server, index) => new Promise(resolve => server.close(() => {
            remaining.delete(index);
            resolve();
        }))));
        let timer;
        try {
            await Promise.race([closing, new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error('Servers did not close: ' + [...remaining])), 5000);
            })]);
        } finally {
            clearTimeout(timer);
            if (fs.existsSync(registry)) fs.unlinkSync(registry);
            if (fs.existsSync(configFile)) fs.unlinkSync(configFile);
            if (fs.existsSync(hostKeyFile)) fs.unlinkSync(hostKeyFile);
            removeDatabase(directory);
            fs.rmdirSync(directory);
        }
    });

    const web = https.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) },
        (req, res) => {
            if (req.url !== '/cookie-test') return res.end('gateway-ready');
            res.setHeader('Set-Cookie', 'Session=abc; Domain=localhost; Path=/; Secure; HttpOnly');
            res.end(req.headers.cookie || '');
        });
    const webSockets = new WebSocket.Server({ server: web });
    webSockets.on('connection', socket => socket.on('message', data => socket.send(data)));
    servers.push(web);
    const webPort = await listen(web);
    const hostKeyFixture = 'ssh2/test/fixtures/keyParser/openssh_new_ed25519';
    const hostKey = {
        public: fs.readFileSync(require.resolve(hostKeyFixture + '.pub')),
        private: fs.readFileSync(require.resolve(hostKeyFixture))
    };
    const fingerprint = 'SHA256:' + createHash('sha256')
        .update(utils.parseKey(hostKey.public).getPublicSSH()).digest('base64').replace(/=+$/, '');
    const ssh = new Server({ hostKeys: [hostKey.private] }, client => {
        client.on('authentication', context => context.accept());
        client.on('ready', () => client.on('session', accept => {
            const session = accept();
            session.on('pty', acceptPty => acceptPty());
            session.on('window-change', acceptChange => acceptChange?.());
            session.on('shell', acceptShell => acceptShell());
        }));
    });
    servers.push(ssh);
    const sshPort = await listen(ssh);
    const probe = net.createServer();
    const portalPort = await listen(probe);
    await new Promise(resolve => probe.close(resolve));
    const enrollmentProbe = net.createServer();
    const enrollmentPort = await listen(enrollmentProbe);
    await new Promise(resolve => enrollmentProbe.close(resolve));

    const routes = [];
    const reserved = new Set([portalPort, enrollmentPort, webPort, sshPort]);
    for (let i = 0; i < 100; i++) {
        const webForward = forward(webPort, tunnelSockets);
        const sshForward = forward(sshPort, tunnelSockets);
        servers.push(webForward, sshForward);
        const webTunnelPort = await listen(webForward);
        const sshTunnelPort = await listen(sshForward);
        reserved.add(webTunnelPort);
        reserved.add(sshTunnelPort);
        routes.push({ webTunnelPort, sshTunnelPort });
    }
    let nextPort = 10000;
    function uniquePort() {
        while (reserved.has(nextPort)) nextPort++;
        const port = nextPort++;
        reserved.add(port);
        return port;
    }
    const gateways = Array.from({ length: 10000 }, (_, i) => ({
        id: 'gateway-' + i, name: 'Gateway ' + i, webHost: 'localhost', webPort: 443,
        browserPort: uniquePort(),
        webTunnelPort: routes[i]?.webTunnelPort || uniquePort(),
        sshTunnelPort: routes[i]?.sshTunnelPort || uniquePort(),
        sshFingerprint: fingerprint, relayBinding: {}, ...(i < 100 ? { webCaFile: cert } : {})
    }));
    fs.writeFileSync(registry, JSON.stringify(gateways));
    fs.writeFileSync(hostKeyFile, hostKey.public);
    const secrets = gateways.map((_gateway, i) => createHash('sha256').update('test-secret-' + i).digest('hex'));
    const profiles = Object.fromEntries(gateways.map((gateway, i) => [gateway.id, {
        tokenHash: createHash('sha256').update(secrets[i]).digest('hex')
    }]));
    fs.writeFileSync(configFile, JSON.stringify({
        listenHost: '127.0.0.1', port: enrollmentPort, tlsCertFile: cert, tlsKeyFile: key,
        relay: { platform: 'Linux', target: 'tunnel@localhost', password: 'test-password', hostPublicKeyFile: hostKeyFile },
        gateways: profiles
    }));
    execFileSync(process.execPath, [path.join(root, 'Import-Enrollment.js'), configFile], {
        cwd: root, env: { ...process.env, GATEWAY_DATA_DIR: directory }, stdio: 'pipe'
    });
    child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: root,
        env: {
            ...process.env, GATEWAY_DATA_DIR: directory,
            PORTAL_PORT: String(portalPort), GATEWAYS_FILE: registry,
            GATEWAY_ENROLLMENT_DISABLED: '', GATEWAY_ENROLLMENT_CONFIG: configFile, GATEWAY_ADDRESS_PORT: '',
            GATEWAY_REGISTRATION_TOKEN: '', PORTAL_PUBLIC_ORIGIN: portalOrigin,
            GATEWAY_PUBLIC_DOMAIN: gatewayPublicDomain, GATEWAY_PUBLIC_HOSTS_FILE: '', GATEWAY_MAX_TERMINALS: '100',
            GATEWAY_MAX_TERMINALS_PER_USER: '100'
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    const setupToken = setupTokenFrom(child);
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    const started = Date.now();
    while (true) {
        if (child.exitCode !== null) throw new Error('Portal exited: ' + stderr);
        try {
            if ((await request(portalPort, portalHost, '/')).status === 200) break;
        } catch (error) {
            if (error.code !== 'ECONNREFUSED') throw error;
        }
        if (Date.now() - started > 30000) throw new Error('Portal did not start: ' + stderr);
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    t.diagnostic('10,000-gateway startup: ' + (Date.now() - started) + ' ms');
    const setup = await request(portalPort, portalHost, '/setup', {
        method: 'POST', headers: { Origin: portalOrigin },
        body: new URLSearchParams({ token: await setupToken, password: 'integration-test-password', confirmation: 'integration-test-password' }).toString()
    });
    assert.equal(setup.status, 303);
    assert.equal((await request(portalPort, portalHost + ':1', '/')).status, 421);
    assert.equal((await request(portalPort, 'gateway-0.' + portalHost, '/')).status, 421);
    assert.equal((await request(portalPort, portalHost, '/', { headers: { 'X-Forwarded-Proto': 'http' } })).status, 400);
    const oversized = await request(portalPort, portalHost, '/login', {
        method: 'POST', headers: { Origin: portalOrigin }, body: 'x'.repeat(4097)
    });
    assert.equal(oversized.status, 413);

    const sessions = await Promise.all(Array.from({ length: 100 }, async (_, i) => {
        const login = await request(portalPort, portalHost, '/login', {
            method: 'POST', headers: { Origin: portalOrigin }, body: 'username=admin&password=integration-test-password'
        });
        assert.equal(login.status, 303);
        assert.match(login.headers['set-cookie'][0], /;\s*Secure/i);
        // __Host- cookies cannot be set or overridden by a sibling gateway host.
        assert.match(login.headers['set-cookie'][0], /^__Host-portal_session=[0-9a-f]{64}; Path=\//);
        assert.doesNotMatch(login.headers['set-cookie'][0], /Domain=/i);
        const cookie = login.headers['set-cookie'][0].split(';')[0];
        const launch = await request(portalPort, portalHost, '/web?id=gateway-' + i, {
            method: 'POST', headers: { Origin: portalOrigin, Cookie: cookie }
        });
        assert.equal(launch.status, 303);
        const destination = new URL(launch.headers.location);
        assert.match(destination.host, new RegExp('^gw-' + gateways[i].browserPort + '-[0-9a-f]{32}\\.github\\.io$'));
        const opened = await request(portalPort, destination.host, destination.pathname + destination.search);
        assert.equal(opened.status, 303);
        assert.match(opened.headers['set-cookie'][0], /;\s*Secure/i);
        assert.match(opened.headers['set-cookie'][0], /^__Host-gateway_session_gateway-\d+=/);
        return { cookie, gatewayCookie: opened.headers['set-cookie'][0].split(';')[0], host: destination.host };
    }));
    const dashboard = url => request(portalPort, portalHost, url, { headers: { Cookie: sessions[0].cookie } });
    const firstPage = await dashboard('/');
    assert.equal(firstPage.status, 200);
    assert.equal(firstPage.headers['strict-transport-security'], 'max-age=31536000');
    assert.ok(firstPage.headers['content-security-policy'].includes("form-action 'self' https://" + sessions[0].host));
    assert.equal((firstPage.body.match(/<td class="gateway-label">/g) || []).length, 50);
    assert.match(firstPage.body, /<th>Status<\/th><th>Label<\/th><th>Hostname<\/th><th>Public IPv4<\/th><th>Public IPv6<\/th><th>Interface IP<\/th><th>Web UI<\/th><th>SSH<\/th>/);
    assert.doesNotMatch(firstPage.body, /HTTPS fingerprint|Local tunnel ports|Gateway services|<th>(?:Enrollment|Access) tags<\/th>/);
    assert.match(firstPage.body, /Page 1 of 200/);
    // Gateways 0-99 have listening tunnel ports in this fixture; the rest are down.
    const gatewayRow = firstPage.body.split('<tr>').find(row => row.includes('Manage gateway-0"'));
    assert.ok(gatewayRow);
    const [statusCell, labelCell, hostnameCell, publicIpv4Cell] = gatewayRow.split('</td>');
    assert.match(statusCell, /^<td class="gateway-status">/);
    assert.equal((statusCell.match(/role="img"/g) || []).length, 2);
    assert.match(statusCell, /aria-label="[^"]*(?:Waiting for connector|Connector online)[^"]*"/);
    assert.match(statusCell, /aria-label="[^"]*Tunnel up[^"]*"/);
    assert.match(firstPage.body, /aria-label="[^"]*Tunnel down \d+ min[^"]*"/);
    assert.match(labelCell, /^<td class="gateway-label">/);
    assert.equal(hostnameCell, '<td><span class="muted">—</span>');
    assert.equal(publicIpv4Cell, '<td><span class="muted">—</span>');
    assert.doesNotMatch(firstPage.body, />Gateway 9999<\/a><\/td>/);
    const secondPage = await dashboard('/?page=2');
    assert.equal((secondPage.body.match(/<td class="gateway-label">/g) || []).length, 50);
    assert.match(secondPage.body, /Page 2 of 200/);
    const searched = await dashboard('/?q=gateway-9999&page=9999');
    assert.equal((searched.body.match(/<td class="gateway-label">/g) || []).length, 1);
    assert.match(searched.body, />Gateway 9999<\/a><\/td>/);
    assert.match(searched.body, /Page 1 of 1/);
    const searchPages = await dashboard('/?q=Gateway+9');
    assert.match(searchPages.body, /q=Gateway\+9&amp;page=2/);
    assert.match((await dashboard('/?q=not-a-registered-gateway')).body, /No gateways match/);
    assert.equal((await dashboard('/?q=' + 'x'.repeat(257))).status, 400);
    assert.equal((await dashboard('/?page=1.5')).status, 200);
    const rename = await request(portalPort, portalHost, '/gateway-label?id=gateway-9999', {
        method: 'POST', headers: { Origin: portalOrigin, Cookie: sessions[0].cookie },
        body: new URLSearchParams({ label: 'Branch <North> & West' }).toString()
    });
    assert.equal(rename.status, 303);
    assert.equal(rename.headers.location, '/gateway?id=gateway-9999');
    assert.match((await dashboard('/?q=Branch')).body, /Branch &lt;North&gt; &amp; West/);
    assert.deepEqual(JSON.parse(fs.readFileSync(registry, 'utf8')), gateways);
    const persisted = openDatabase(directory);
    assert.equal(new GatewayRegistry(persisted.db).get('gateway-9999').label, 'Branch <North> & West');
    persisted.db.close();
    const webRequests = sessions.map(session =>
        request(portalPort, session.host, '/', { headers: { Cookie: session.gatewayCookie } }));
    const sshRequests = sessions.map((session, i) => openTerminal(portalPort, 'gateway-' + i, session.cookie)
        .then(ws => { terminals.push(ws); }));
    const results = await Promise.all([...webRequests, ...sshRequests]);
    for (const response of results.slice(0, 100)) {
        assert.equal(response.status, 200);
        assert.equal(response.body, 'gateway-ready');
    }
    await assert.rejects(openTerminal(portalPort, 'gateway-0', sessions[0].cookie), /Upgrade returned 503/);

    // The browser scopes gateway cookies by hostname. The proxy preserves names and removes Domain attributes.
    const cookieSet = await request(portalPort, sessions[0].host, '/cookie-test', { headers: { Cookie: sessions[0].gatewayCookie } });
    assert.equal(cookieSet.headers['set-cookie'][0], 'Session=abc; Path=/; Secure; HttpOnly');
    const forwarded = await request(portalPort, sessions[0].host, '/cookie-test', {
        headers: { Cookie: [sessions[0].gatewayCookie, sessions[1].gatewayCookie, sessions[0].cookie,
            'Session=mine', 'theme=dark'].join('; ') }
    });
    assert.equal(forwarded.body, 'Session=mine; theme=dark');

    const reverse = httpProxy.createProxyServer({ target: 'http://127.0.0.1:' + portalPort, ws: true });
    const front = https.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, (req, res) => {
        req.headers['x-forwarded-proto'] = 'https';
        reverse.web(req, res);
    });
    front.on('connection', socket => {
        frontSockets.add(socket);
        socket.once('close', () => frontSockets.delete(socket));
    });
    front.on('upgrade', (req, socket, head) => {
        req.headers['x-forwarded-proto'] = 'https';
        reverse.ws(req, socket, head);
    });
    servers.push(front);
    const frontPort = await listen(front);
    const throughTls = await new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1', servername: 'localhost', port: frontPort, ca: fs.readFileSync(cert),
            headers: { Host: sessions[0].host, Cookie: sessions[0].gatewayCookie }
        }, res => { const chunks = []; res.on('data', chunk => chunks.push(chunk)); res.on('end', () => resolve(Buffer.concat(chunks).toString())); });
        req.on('error', reject);
        req.end();
    });
    assert.equal(throughTls, 'gateway-ready');
    await new Promise((resolve, reject) => {
        const ws = new WebSocket('wss://127.0.0.1:' + frontPort + '/', {
            servername: 'localhost', ca: fs.readFileSync(cert),
            headers: {
                Host: sessions[0].host, Origin: 'https://' + sessions[0].host,
                Cookie: sessions[0].gatewayCookie
            }
        });
        ws.once('error', reject);
        ws.once('open', () => ws.send('gateway-websocket'));
        ws.once('message', data => {
            try {
                assert.equal(data.toString(), 'gateway-websocket');
                ws.close();
            } catch (error) {
                ws.terminate();
                reject(error);
            }
        });
        ws.once('close', resolve);
    });

    const agent = new https.Agent({ keepAlive: true, maxSockets: 128, ca: fs.readFileSync(cert) });
    t.after(() => agent.destroy());
    const leaseStart = Date.now();
    const leases = gateways.map((gateway, i) => new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1', servername: 'localhost', port: enrollmentPort, path: '/api/enroll/lease',
            method: 'POST', agent,
            headers: { Authorization: 'Bearer ' + secrets[i], 'Content-Type': 'application/json' }
        }, res => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
        req.on('error', reject);
        req.end(JSON.stringify({ id: gateway.id, ...(i < 100 ? {
            hostname: 'branch-' + i + '.example.net', publicIpv4: i === 99 ? '8.8.8.8' : null
        } : {}) }));
    }));
    const leaseStatuses = await Promise.all(leases);
    const leaseMs = Date.now() - leaseStart;
    t.diagnostic('10,000 TLS lease requests with 100 SSH sessions open: ' + leaseMs + ' ms');
    assert.ok(leaseStatuses.every(status => status === 204));
    const identitySearch = await dashboard('/?q=branch-99.example.net');
    assert.equal((identitySearch.body.match(/<td class="gateway-label">/g) || []).length, 1);
    assert.match(identitySearch.body, />Gateway 99<\/a><\/td>/);
    assert.match(identitySearch.body, /<td>branch-99\.example\.net<\/td><td>8\.8\.8\.8 <span class="muted">\(last known\)<\/span><\/td>/);
    assert.match((await dashboard('/?q=branch-98.example.net')).body,
        /<td>branch-98\.example\.net<\/td><td><span class="muted">Unavailable<\/span><\/td>/);
});

test('gateway registration, labels, addresses and revocations persist without legacy JSON after restart', { timeout: 20000 }, async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-restart-test-'));
    const file = path.join(directory, 'gateways.json');
    const probe = net.createServer();
    const port = await listen(probe);
    await new Promise(resolve => probe.close(resolve));
    const addressProbe = net.createServer();
    const addressPort = await listen(addressProbe);
    await new Promise(resolve => addressProbe.close(resolve));
    const apiProbe = net.createServer();
    const apiPort = await listen(apiProbe);
    await new Promise(resolve => apiProbe.close(resolve));
    const registrationToken = 'a'.repeat(64);
    const addressToken = 'b'.repeat(64);
    const gateway = {
        id: 'branch', name: 'Branch', webHost: 'localhost', webPort: 443,
        browserPort: 11000, webTunnelPort: 11001, sshTunnelPort: 11002,
        sshFingerprint: 'SHA256:' + 'A'.repeat(43),
        addressTokenHash: createHash('sha256').update(addressToken).digest('hex')
    };
    fs.writeFileSync(file, JSON.stringify([gateway]));
    const environment = {
        ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: file,
        PORTAL_PORT: String(port), GATEWAY_ADDRESS_PORT: String(addressPort),
        GATEWAY_ENROLLMENT_DISABLED: 'true', GATEWAY_REGISTRATION_TOKEN: registrationToken, GATEWAY_API_PORT: String(apiPort),
        PORTAL_PUBLIC_ORIGIN: portalOrigin, GATEWAY_PUBLIC_DOMAIN: ''
    };
    let child;
    const stop = async () => {
        if (child && child.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
    };
    t.after(async () => {
        await stop();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const start = async initial => {
        child = spawn(process.execPath, [path.join(root, 'server.js')], {
            cwd: directory, env: environment, stdio: ['ignore', 'pipe', 'pipe']
        });
        const setupToken = initial ? setupTokenFrom(child) : undefined;
        for (let i = 0; i < 100; i++) {
            try {
                if ((await request(port, portalHost, '/')).status === 200) return setupToken;
            } catch (error) {
                if (error.code !== 'ECONNREFUSED') throw error;
            }
            if (child.exitCode !== null) throw new Error('Restart fixture exited: ' + child.exitCode);
            await new Promise(resolve => setTimeout(resolve, 50));
        }
        throw new Error('Restart fixture failed to start.');
    };
    const token = await start(true);
    const post = (url, values, cookie) => request(port, portalHost, url, {
        method: 'POST', headers: { Origin: portalOrigin, ...(cookie ? { Cookie: cookie } : {}) },
        body: new URLSearchParams(values).toString()
    });
    assert.equal((await post('/setup', { token, password: 'persistent-password', confirmation: 'persistent-password' })).status, 303);
    const login = await post('/login', { username: 'admin', password: 'persistent-password' });
    const cookie = login.headers['set-cookie'][0].split(';')[0];
    assert.equal((await post('/gateway-label?id=branch', { label: 'North Branch' }, cookie)).status, 303);
    const added = { ...gateway, id: 'retired', name: 'Retired', browserPort: 11003, webTunnelPort: 11004, sshTunnelPort: 11005 };
    // In remote mode the provisioning API is never reachable through the public listener.
    assert.equal((await request(port, portalHost, '/api/gateways', {
        method: 'POST', headers: { Authorization: 'Bearer ' + registrationToken, 'Content-Type': 'application/json' },
        body: JSON.stringify(added)
    })).status, 404);
    assert.equal((await request(apiPort, 'portal.example.com', '/api/gateways', {
        method: 'POST', headers: { Authorization: 'Bearer ' + registrationToken, 'Content-Type': 'application/json' },
        body: JSON.stringify(added)
    })).status, 421);
    assert.equal((await request(apiPort, 'localhost:' + apiPort, '/api/gateways', {
        method: 'POST', headers: { Authorization: 'Bearer ' + registrationToken, 'Content-Type': 'application/json' },
        body: JSON.stringify(added)
    })).status, 201);
    assert.equal((await post('/unregister?id=retired', {}, cookie)).status, 303);
    assert.equal((await request(addressPort, 'localhost:' + addressPort, '/api/gateways/branch/address', {
        method: 'POST', headers: { Authorization: 'Bearer ' + addressToken, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: '192.168.10.55' })
    })).status, 200);
    assert.equal(fs.existsSync(file + '.addresses.json'), false);
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), [gateway]);
    await stop();
    fs.unlinkSync(file);
    await start(false);
    const newLogin = await post('/login', { username: 'admin', password: 'persistent-password' });
    assert.equal(newLogin.status, 303);
    const newCookie = newLogin.headers['set-cookie'][0].split(';')[0];
    const dashboard = await request(port, portalHost, '/?q=192.168.10.55', { headers: { Cookie: newCookie } });
    assert.match(dashboard.body, /North Branch/);
    assert.match(dashboard.body, /192\.168\.10\.55 <span class="muted">\(last known\)<\/span>/);
    const revoked = await request(port, portalHost, '/?q=retired', { headers: { Cookie: newCookie } });
    assert.match(revoked.body, /No gateways match/);
    assert.equal((await request(apiPort, 'localhost:' + apiPort, '/api/gateways', {
        method: 'POST', headers: { Authorization: 'Bearer ' + registrationToken, 'Content-Type': 'application/json' },
        body: JSON.stringify(added)
    })).status, 410);
    assert.equal((await request(port, portalHost, '/portal.css')).status, 200);
});
