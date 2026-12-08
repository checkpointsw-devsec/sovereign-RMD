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
const { ApiTokens } = require('../lib/api-tokens');
const { GatewayRegistry } = require('../lib/gateway-registry');
const { openDatabase } = require('../lib/portal-database');

const root = path.resolve(__dirname, '..');
const portalHost = 'portal.example.com';
const portalOrigin = 'https://' + portalHost;
const password = 'group-access-test-password';
const legacyToken = 'f'.repeat(64);

function request(port, route, { host = portalHost, method = 'GET', headers = {}, body } = {}) {
    return new Promise((resolve, reject) => {
        const req = http.request({
            host: '127.0.0.1', port, path: route, method, agent: false,
            headers: {
                Host: host, 'X-Forwarded-Proto': 'https', ...headers,
                ...(body !== undefined ? { 'Content-Length': Buffer.byteLength(body) } : {})
            }
        }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
            res.on('error', reject);
        });
        req.on('error', reject);
        req.end(body);
    });
}

async function reservePorts(count) {
    const listeners = Array.from({ length: count }, () => net.createServer().listen(0, '127.0.0.1'));
    await Promise.all(listeners.map(server => once(server, 'listening')));
    const ports = listeners.map(server => server.address().port);
    await Promise.all(listeners.map(server => new Promise(resolve => server.close(resolve))));
    return ports;
}

async function startPortal(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-group-api-test-'));
    let child;
    let exited;
    t.after(async () => {
        if (child?.exitCode === null && child.signalCode === null) child.kill();
        await exited;
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const [port, apiPort, ...gatewayPorts] = await reservePorts(8);
    const gatewayFile = path.join(directory, 'missing-gateways.json');
    const { db } = openDatabase(directory);
    const registry = new GatewayRegistry(db);
    registry.initialize(gatewayFile, () => {});
    for (const [index, [id, name, accessTags]] of [
        ['lab', 'Lab gateway', ['north', 'emergency']], ['field', 'Field gateway', ['field']]
    ].entries()) {
        const [browserPort, webTunnelPort, sshTunnelPort] = gatewayPorts.slice(index * 3);
        registry.add({ id, name, accessTags, browserPort, webTunnelPort, sshTunnelPort,
            webHost: 'localhost', webPort: 443, sshFingerprint: 'SHA256:' + 'A'.repeat(43) });
    }
    const tokens = new ApiTokens(db);
    const manager = tokens.create('group access manager', ['gateways', 'groups', 'users'], 'admin', 1).secret;
    const groupOnly = tokens.create('group manager', ['groups'], 'admin', 1).secret;
    const userOnly = tokens.create('user manager', ['users'], 'admin', 1).secret;
    assert.ok(manager && groupOnly && userOnly);
    db.close();

    child = spawn(process.execPath, [path.join(root, 'server.js')], {
        cwd: directory,
        env: {
            ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: gatewayFile,
            GATEWAY_DEVELOPMENT_PLATFORM: 'true', GATEWAY_ENROLLMENT_DISABLED: 'true',
            GATEWAY_ADDRESS_PORT: '', GATEWAY_API_PORT: String(apiPort), GATEWAY_REGISTRATION_TOKEN: legacyToken,
            PORTAL_PORT: String(port), PORTAL_PUBLIC_ORIGIN: portalOrigin, PORTAL_REQUIRE_MFA: 'false',
            GATEWAY_PUBLIC_DOMAIN: 'github.io', GATEWAY_PUBLIC_HOSTS_FILE: ''
        },
        stdio: ['ignore', 'ignore', 'pipe']
    });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    exited = once(child, 'exit');
    const api = async (method, route, json, expected = 200, bearer = manager) => {
        const res = await request(apiPort, route, {
            host: 'localhost:' + apiPort, method,
            headers: { Authorization: 'Bearer ' + bearer, 'Content-Type': 'application/json' },
            body: json === undefined ? undefined : JSON.stringify(json)
        });
        assert.equal(res.status, expected, method + ' ' + route + ': ' + res.body);
        return res.body ? JSON.parse(res.body) : undefined;
    };
    const form = (route, fields, cookie) => request(port, route, {
        method: 'POST', headers: { Origin: portalOrigin, ...(cookie ? { Cookie: cookie } : {}) },
        body: new URLSearchParams(fields).toString()
    });
    for (let attempt = 0; attempt < 100; attempt++) {
        if (child.exitCode !== null) throw new Error('Group access portal exited: ' + stderr);
        try {
            const token = fs.readFileSync(path.join(directory, 'setup-token.txt'), 'utf8').trim();
            assert.equal((await form('/setup', { token, password, confirmation: password })).status, 303);
            return { port, api, form, groupOnly, userOnly };
        } catch (error) {
            if (!['ENOENT', 'ECONNREFUSED'].includes(error.code)) throw error;
            await delay(50);
        }
    }
    throw new Error('Group access portal did not start: ' + stderr);
}

test('scoped tag and group APIs update live operator access without losing overlapping grants', { timeout: 15000 }, async t => {
    const { port, api, form, groupOnly, userOnly } = await startPortal(t);
    const lab = '/api/gateways/lab';
    const viewer = '/api/users/viewer';
    const groups = '/api/groups';
    const team = groups + '/team';
    const backup = groups + '/backup';
    const tags = '/access-tags';
    const members = '/members';

    await api('GET', groups, undefined, 401, userOnly);
    await api('GET', groups, undefined, 401, legacyToken);
    await api('POST', lab + tags, { accessTags: ['forbidden'] }, 401, groupOnly);
    await api('DELETE', viewer + tags, { accessTags: ['forbidden'] }, 401, groupOnly);
    await api('POST', '/api/gateways/missing' + tags, { accessTags: ['field'] }, 404);
    await api('DELETE', '/api/users/missing' + tags, { accessTags: ['field'] }, 404);

    await Promise.all([
        api('POST', lab + tags, { accessTags: [' north ', 'shared'] }),
        api('POST', lab + tags, { accessTags: ['temporary'] })
    ]);
    assert.deepEqual(new Set((await api('GET', lab)).accessTags), new Set(['north', 'emergency', 'shared', 'temporary']));
    assert.deepEqual((await api('DELETE', lab + tags, { accessTags: ['temporary', 'absent'] })).accessTags,
        ['north', 'emergency', 'shared']);
    await api('POST', lab + tags, { accessTags: ['bad,tag'] }, 400);

    for (const username of ['viewer', 'guest']) await api('POST', '/api/users', { username, password, role: 'operator' }, 201);
    const response = await form('/login', { username: 'viewer', password });
    assert.equal(response.status, 303, response.body);
    const cookie = response.headers['set-cookie'][0].split(';')[0];
    const get = route => request(port, route, { headers: { Cookie: cookie } });
    assert.equal((await get('/ssh?id=lab')).status, 404);
    assert.deepEqual((await api('POST', viewer + tags, { accessTags: ['shared', 'North', 'shared'] })).accessTags, ['shared', 'North']);
    assert.equal((await get('/ssh?id=lab')).status, 200);
    assert.equal((await get('/ssh?id=field')).status, 404);
    await api('POST', viewer + tags, { accessTags: 'field' }, 400);

    await api('POST', groups, { name: 'Team', accessTags: ['shared'] }, 201, groupOnly);
    await api('POST', groups, { name: 'team' }, 409);
    await api('POST', groups, { name: 'bad/group' }, 400);
    await api('POST', groups, { name: 'backup', accessTags: ['shared'] }, 201);
    assert.deepEqual((await api('GET', groups)).groups.map(group => group.name).sort(), ['backup', 'team']);
    await api('GET', groups + '/missing', undefined, 404);

    await api('POST', team + members, { members: ['viewer', 'missing'] }, 404);
    assert.deepEqual((await api('GET', team + members)).members, []);
    assert.deepEqual((await api('POST', team + members, { members: ['viewer', 'GUEST', 'viewer'] })).members, ['guest', 'viewer']);
    assert.deepEqual((await api('POST', backup + members, { members: ['viewer'] })).members, ['viewer']);
    assert.deepEqual((await api('GET', viewer)).groups, ['backup', 'team']);
    assert.deepEqual((await api('POST', team + tags, { accessTags: ['shared', 'field', 'extra'] })).accessTags, ['shared', 'field', 'extra']);
    assert.match((await get('/')).body, />Field gateway</);
    assert.equal((await get('/ssh?id=field')).status, 200);

    const ws = new WebSocket('ws://127.0.0.1:' + port + '/terminal?id=field', {
        headers: { Host: portalHost, Origin: portalOrigin, Cookie: cookie, 'X-Forwarded-Proto': 'https' }
    });
    t.after(() => ws.terminate());
    await once(ws, 'open');
    const closed = once(ws, 'close');
    const launch = await form('/web?id=field', {}, cookie);
    assert.equal(launch.status, 303, launch.body);
    const ticket = new URL(launch.headers.location);

    assert.deepEqual((await api('DELETE', viewer + tags, { accessTags: ['shared', 'absent'] })).accessTags, ['North']);
    assert.equal((await get('/ssh?id=lab')).status, 200);
    const renamed = groups + '/field-team';
    await api('PATCH', team, { name: 'backup', accessTags: [] }, 409);
    assert.equal((await get('/ssh?id=field')).status, 200);
    assert.equal((await api('PATCH', team, { name: 'Field-Team', accessTags: ['shared', 'field'] })).name, 'field-team');
    await api('GET', team, undefined, 404);
    assert.deepEqual((await api('GET', renamed + members)).members, ['guest', 'viewer']);
    assert.deepEqual((await api('GET', viewer)).groups, ['backup', 'field-team']);
    assert.equal((await get('/ssh?id=field')).status, 200);

    assert.deepEqual((await api('DELETE', renamed + tags, { accessTags: ['field', 'absent'] })).accessTags, ['shared']);
    assert.equal((await closed)[0], 1008);
    assert.equal((await request(port, ticket.pathname + ticket.search, { host: ticket.host })).status, 403);
    assert.equal((await get('/ssh?id=field')).status, 404);
    assert.doesNotMatch((await get('/')).body, />Field gateway</);
    assert.deepEqual((await api('DELETE', renamed + members, { members: ['viewer'] })).members, ['guest']);
    assert.equal((await get('/ssh?id=lab')).status, 200);
    await api('DELETE', backup, undefined, 204);
    assert.equal((await get('/ssh?id=lab')).status, 404);
    assert.deepEqual((await api('GET', viewer)).groups, []);

    await api('DELETE', '/api/users/guest', undefined, 204);
    assert.deepEqual((await api('GET', renamed + members)).members, []);
    await api('DELETE', renamed, undefined, 204);
    assert.deepEqual((await api('GET', groups)).groups, []);
});

test('administrators manage groups in the UI and only authorized API tokens can change administrator access',
    { timeout: 15000 }, async t => {
        const { port, api, form, groupOnly } = await startPortal(t);
        const user = '/api/users/field-tech';
        const group = '/api/groups/north-team';
        const members = group + '/members';
        const detail = '/groups?group=north-team';
        await api('POST', '/api/users', { username: 'field-tech', password, role: 'operator' }, 201);
        const signIn = async username => {
            const response = await form('/login', { username, password });
            assert.equal(response.status, 303, response.body);
            return response.headers['set-cookie'][0].split(';')[0];
        };
        const admin = await signIn('admin');
        const operator = await signIn('field-tech');
        const get = (route, cookie) => request(port, route, { headers: { Cookie: cookie } });
        const post = (route, fields) => form(route, fields, admin);

        assert.doesNotMatch((await get('/', operator)).body, /href="\/groups"/);
        assert.equal((await get('/groups', operator)).status, 403);
        assert.equal((await form('/groups', { action: 'create', newName: 'unauthorized', role: 'admin' }, operator)).status, 403);
        const page = await get('/groups', admin);
        assert.equal(page.status, 200);
        assert.match(page.body, /<a href="\/groups" aria-current="page">Groups<\/a>/);
        assert.match(page.body, /Create group/);
        const created = await post('/groups', { action: 'create', newName: 'North-Team', role: 'operator', accessTags: 'north & west' });
        assert.equal(created.status, 303, created.body);
        assert.equal(created.headers.location, detail + '&saved=created');
        assert.match((await get(detail, admin)).body, /north &amp; west/);
        assert.deepEqual(await api('GET', group), { name: 'north-team', role: 'operator', accessTags: ['north & west'] });
        assert.equal((await post(detail, { action: 'add-tags', accessTags: 'field, north' })).status, 303);
        assert.equal((await post(detail, { action: 'remove-tag', tag: 'north & west' })).status, 303);
        assert.deepEqual((await api('GET', group)).accessTags, ['field', 'north']);
        assert.equal((await post(detail, { action: 'add-member', member: 'field-tech' })).status, 303);
        assert.deepEqual((await api('GET', members)).members, ['field-tech']);
        assert.equal((await get('/ssh?id=field', operator)).status, 200);
        assert.equal((await get('/users', operator)).status, 403);

        await api('POST', '/api/groups', { name: 'privileged', role: 'admin' }, 403, groupOnly);
        await api('PATCH', group, { role: 'admin' }, 403, groupOnly);
        assert.equal((await post(detail, { action: 'update', newName: 'north-team', role: 'admin' })).status, 303);
        assert.equal((await api('GET', group)).role, 'admin');
        assert.equal((await api('GET', user)).effectiveRole, 'admin');
        assert.equal((await get('/users', operator)).status, 200);
        await api('POST', members, { members: ['field-tech'] }, 403, groupOnly);
        await api('DELETE', members, { members: ['field-tech'] }, 403, groupOnly);
        await api('PATCH', group, { role: 'operator' }, 403, groupOnly);
        await api('DELETE', group, undefined, 403, groupOnly);
        assert.equal((await post(detail, { action: 'remove-member', member: 'field-tech' })).status, 303);
        assert.equal((await api('GET', user)).effectiveRole, 'operator');
        assert.equal((await get('/users', operator)).status, 403);
        assert.equal((await get('/ssh?id=field', operator)).status, 404);

        await api('POST', members, { members: ['field-tech'] });
        assert.equal((await get('/users', operator)).status, 200);
        await api('PATCH', group, { role: 'operator' });
        assert.equal((await get('/users', operator)).status, 403);
        assert.equal((await get('/ssh?id=field', operator)).status, 200);
        assert.equal((await post(detail, { action: 'delete' })).status, 400);
        assert.equal((await post(detail, { action: 'delete', confirm: 'yes' })).status, 303);
        await api('GET', group, undefined, 404);
    });
