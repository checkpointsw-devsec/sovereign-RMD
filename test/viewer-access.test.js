'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { test } = require('node:test');
const WebSocket = require('ws');

const root = path.resolve(__dirname, '..');
const host = 'portal.example.com';
const origin = 'https://' + host;
const password = 'viewer-test-password';

function request(port, route, { hostname = host, cookie, fields } = {}) {
    return new Promise((resolve, reject) => {
        const req = http.request({
            host: '127.0.0.1', port, path: route, method: fields ? 'POST' : 'GET', agent: false,
            headers: {
                Host: hostname, 'X-Forwarded-Proto': 'https',
                ...(cookie && { Cookie: cookie }), ...(fields && { Origin: origin })
            }
        }, res => {
            let body = '';
            res.setEncoding('utf8');
            res.on('data', chunk => { body += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
            res.on('error', reject);
        });
        req.on('error', reject);
        req.end(fields ? new URLSearchParams(fields).toString() : undefined);
    });
}

function terminal(port, id, cookie) {
    return new WebSocket('ws://127.0.0.1:' + port + '/terminal?id=' + id, {
        headers: { Host: host, Origin: origin, Cookie: cookie, 'X-Forwarded-Proto': 'https' }
    });
}

const sessionCookie = response => response.headers['set-cookie'][0].split(';')[0];

const testGateways = [
    ['hidden-0', 'Hidden gateway 0', ['north', 'private-rollout']],
    ...Array.from({ length: 49 }, (_, index) => ['hidden-' + (index + 1), 'Hidden gateway ' + (index + 1)]),
    ['north-gateway', 'North branch', ['spring-rollout']], ['south-gateway', 'South branch'], ['untagged', 'No tags yet']
];

async function startPortal(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-viewer-test-'));
    let child;
    let exited;
    t.after(async () => {
        if (child?.exitCode === null && child.signalCode === null) child.kill();
        try {
            await exited;
        } finally {
            fs.rmSync(directory, { recursive: true, force: true });
        }
    });
    const probe = net.createServer();
    probe.listen(0, '127.0.0.1');
    await once(probe, 'listening');
    const port = probe.address().port;
    await new Promise(resolve => probe.close(resolve));

    const registry = path.join(directory, 'gateways.json');
    let nextPort = 20000;
    const gatewayPort = () => {
        if (nextPort === port) nextPort++;
        return nextPort++;
    };
    fs.writeFileSync(registry, JSON.stringify(testGateways.map(([id, name, enrollmentTags]) => ({
        id, name, webHost: 'localhost', webPort: 443,
        browserPort: gatewayPort(), webTunnelPort: gatewayPort(), sshTunnelPort: gatewayPort(),
        sshFingerprint: 'SHA256:' + 'A'.repeat(43), enrollmentTags
    }))));

    child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: root,
        env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: registry,
            GATEWAY_DEVELOPMENT_PLATFORM: 'true', GATEWAY_ENROLLMENT_DISABLED: 'true',
            GATEWAY_ADDRESS_PORT: '', GATEWAY_REGISTRATION_TOKEN: '', GATEWAY_API_PORT: '',
            PORTAL_PORT: String(port), PORTAL_PUBLIC_ORIGIN: origin, PORTAL_REQUIRE_MFA: 'false',
            GATEWAY_PUBLIC_DOMAIN: 'github.io', GATEWAY_PUBLIC_HOSTS_FILE: ''
        },
        stdio: ['ignore', 'ignore', 'pipe']
    });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    exited = once(child, 'exit');
    const getToken = () => fs.readFileSync(path.join(directory, 'setup-token.txt'), 'utf8').trim();
    for (let attempt = 0; attempt < 100; attempt++) {
        if (child.exitCode !== null) throw new Error('Portal exited before setup: ' + stderr);
        try {
            const setup = await request(port, '/setup', { fields: { token: getToken(), password, confirmation: password } });
            assert.equal(setup.status, 303, setup.body);
            return port;
        } catch (error) {
            if (!['ENOENT', 'ECONNREFUSED'].includes(error.code)) throw error;
            await delay(50);
        }
    }
    throw new Error('Portal did not start: ' + stderr);
}

test('operator access tags govern gateway search, direct access, and existing sessions', { timeout: 15000 }, async t => {
    const port = await startPortal(t);
    const get = (route, cookie) => request(port, route, { cookie });
    const post = (route, fields, cookie) => request(port, route, { cookie, fields });
    const signIn = async username => {
        const login = await post('/login', { username, password });
        assert.equal(login.status, 303, login.body);
        return sessionCookie(login);
    };
    const admin = await signIn('admin');
    const setGatewayTags = async (id, accessTags) => {
        const response = await post('/gateway-access-tags?id=' + id, { accessTags }, admin);
        assert.equal(response.status, 303, response.body);
    };
    await setGatewayTags('north-gateway', 'north, common');
    await setGatewayTags('south-gateway', 'south, common');
    await setGatewayTags('hidden-0', 'west');

    const createUser = async (username, role, accessTags = '') => {
        const response = await post('/users', { action: 'create', username, role, accessTags, password, confirmation: password }, admin);
        assert.equal(response.status, 303, response.body);
        return signIn(username);
    };
    const viewer = await createUser('viewer', 'operator', 'north, south');
    const untaggedViewer = await createUser('no-tags', 'operator');

    const dashboard = await get('/?page=2', viewer);
    assert.equal(dashboard.status, 200);
    assert.match(dashboard.body, /Page 1 of 1 · 2 gateways/);
    assert.match(dashboard.body, />North branch</);
    assert.match(dashboard.body, />South branch</);
    assert.doesNotMatch(dashboard.body, />Hidden gateway|>No tags yet</);
    assert.match((await get('/?q=Hidden', viewer)).body, /No gateways match your search/);
    assert.match((await get('/?q=branch', viewer)).body, /Page 1 of 1 · 2 gateways/);
    assert.match((await get('/?q=COMMON', viewer)).body, /Page 1 of 1 · 2 gateways/);
    assert.match((await get('/?q=SPRING-ROLLOUT', viewer)).body, />North branch</);
    assert.match((await get('/?q=PRIVATE-ROLLOUT', admin)).body, />Hidden gateway 0</);
    assert.match((await get('/?q=PRIVATE-ROLLOUT', viewer)).body, /No gateways match your search/);
    assert.match((await get('/?q=WEST', viewer)).body, /No gateways match your search/);
    assert.match((await get('/', untaggedViewer)).body, /No gateways available/);
    const unfiltered = await get('/?page=2', admin);
    assert.match(unfiltered.body, /Page 2 of 2 · 53 gateways/);
    assert.match(unfiltered.body, />No tags yet</);
    assert.equal((await get('/ssh?id=untagged', admin)).status, 200);

    assert.equal((await get('/ssh?id=north-gateway', viewer)).status, 200);
    assert.equal((await get('/ssh?id=north-gateway', untaggedViewer)).status, 404);
    for (const id of ['hidden-0', 'untagged']) {
        assert.equal((await get('/ssh?id=' + id, viewer)).status, 404);
        assert.equal((await post('/web?id=' + id, {}, viewer)).status, 404);
    }
    assert.equal((await post('/gateway-access-tags?id=untagged', { accessTags: 'north' }, viewer)).status, 403);
    assert.equal((await post('/users', { action: 'access-tags', username: 'viewer', accessTags: 'west' }, viewer)).status, 403);
    await assert.rejects(once(terminal(port, 'hidden-0', viewer), 'open'), { code: 'ECONNRESET' });

    const liveTerminal = terminal(port, 'north-gateway', viewer);
    t.after(() => liveTerminal.terminate());
    await once(liveTerminal, 'open');
    const closed = once(liveTerminal, 'close');
    const launch = async id => {
        const response = await post('/web?id=' + id, {}, viewer);
        assert.equal(response.status, 303, response.body);
        return new URL(response.headers.location);
    };
    const opened = await launch('north-gateway');
    const gatewayResponse = await request(port, opened.pathname + opened.search, { hostname: opened.host });
    assert.equal(gatewayResponse.status, 303);
    const gatewayCookie = sessionCookie(gatewayResponse);
    const unclaimed = await launch('north-gateway');

    await setGatewayTags('north-gateway', 'common');
    assert.equal((await get('/ssh?id=north-gateway', viewer)).status, 404);
    assert.equal((await request(port, '/', { hostname: opened.host, cookie: gatewayCookie })).status, 403);
    assert.equal((await request(port, unclaimed.pathname + unclaimed.search, { hostname: unclaimed.host })).status, 403);
    assert.equal((await closed)[0], 1008);
    const remaining = await get('/', viewer);
    assert.match(remaining.body, />South branch</);
    assert.doesNotMatch(remaining.body, />North branch</);
    const southTicket = await launch('south-gateway');

    const userPage = await get('/users', admin);
    assert.match(userPage.body, /Direct access tags/);
    assert.match(userPage.body, /Add access tags/);
    assert.match(userPage.body, /Remove access tags/);
    const added = await post('/users', { action: 'add-access-tags', username: 'viewer', accessTags: 'west' }, admin);
    assert.equal(added.status, 303, added.body);
    assert.equal((await get('/ssh?id=hidden-0', viewer)).status, 200);
    assert.equal((await get('/ssh?id=south-gateway', viewer)).status, 200);
    const removed = await post('/users', { action: 'remove-access-tags', username: 'viewer', accessTags: 'south' }, admin);
    assert.equal(removed.status, 303, removed.body);
    assert.equal((await request(port, southTicket.pathname + southTicket.search, { hostname: southTicket.host })).status, 403);
    assert.equal((await get('/ssh?id=south-gateway', viewer)).status, 404);
    assert.equal((await get('/ssh?id=hidden-0', viewer)).status, 200);
    const updatedViewer = await signIn('viewer');
    assert.equal((await get('/ssh?id=hidden-0', updatedViewer)).status, 200);
});
