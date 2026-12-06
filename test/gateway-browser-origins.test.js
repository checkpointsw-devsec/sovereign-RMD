'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { remoteBrowserOrigins } = require('../lib/gateway-browser-origins');

const portal = new URL('https://portal.example.test:8443');
const gateway = { id: 'gw7FCBF460', browserPort: 20000, sshFingerprint: 'test-key' };

test('wildcard hosts require a public suffix isolated from the administrative portal', () => {
    assert.throws(() => remoteBrowserOrigins(portal, { domain: 'gateways.example.test' }), /Public Suffix List/);
    assert.throws(() => remoteBrowserOrigins(new URL('https://portal.github.io'), { domain: 'github.io' }), /outside/);
    const origins = remoteBrowserOrigins(portal, { domain: 'Github.IO' });
    const original = new URL(origins.origin(gateway));
    assert.match(original.host, /^gw-20000-[a-f0-9]{32}\.github\.io:8443$/);
    assert.deepEqual(origins.match(original.host.toUpperCase()), { browserPort: 20000 });
    assert.equal(origins.match('portal.example.test:20000'), undefined);
    assert.notEqual(origins.origin({ ...gateway, sshFingerprint: 'different-key' }), original.origin);
    assert.notEqual(origins.origin({ ...gateway, id: 'different-id' }), original.origin);
});

test('explicit hosts cannot share a cookie domain with each other or the administrative portal', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-origins-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const hostsFile = path.join(directory, 'hosts.json');
    function config(entries) {
        fs.writeFileSync(hostsFile, JSON.stringify(entries));
        return remoteBrowserOrigins(portal, { hostsFile });
    }
    assert.throws(() => config({ 'gateway-a': 'web.example.test' }), /scope browser cookies/);
    assert.throws(() => config({ 'gateway-a': 'one.branch.test', 'gateway-b': 'two.branch.test' }), /scope browser cookies/);
    assert.throws(() => config({ 'gateway-a': '127.0.0.1' }), /invalid/);

    const origins = config({ gw7FCBF460: 'ui.branch-one.test', 'gateway-b': 'ui.branch-two.test' });
    assert.equal(origins.origin(gateway), 'https://ui.branch-one.test:8443');
    assert.deepEqual(origins.match('ui.branch-one.test:8443'), { id: 'gw7fcbf460' });
    assert.equal(origins.origin({ id: 'gateway-c' }), undefined);
    assert.equal(origins.match('ui.branch-one.test'), undefined);
    assert.throws(() => remoteBrowserOrigins(portal, { hostsFile, domain: 'github.io' }), /Configure one/);
});
