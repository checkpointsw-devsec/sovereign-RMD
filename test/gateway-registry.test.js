'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { openDatabase } = require('../lib/portal-database');
const { GatewayRegistry } = require('../lib/gateway-registry');

function fixture(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-registry-test-'));
    const store = openDatabase(directory);
    t.after(() => {
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    return { store, registry: new GatewayRegistry(store.db), file: path.join(directory, 'gateways.json') };
}

function gateway(id = 'lab', base = 10000) {
    return { id, name: 'Lab ' + id, webHost: 'localhost', webPort: 443,
        browserPort: base, webTunnelPort: base + 1, sshTunnelPort: base + 2,
        sshFingerprint: 'SHA256:' + 'A'.repeat(43) };
}

test('legacy registry and addresses migrate once and preserve trust, identity and revocation', t => {
    const { registry, file, store } = fixture(t);
    const original = {
        ...gateway(), label: 'My gateway', addressTokenHash: 'a'.repeat(64), hostname: 'gaia.example.net',
        publicIpv4: null, publicIpv6: '2001:4860:4860::8888', webHttpsPort: 4434,
        webTrustedCertificate: 'preserved PEM', webTrustedHost: 'gaia.example.net', webCertificateTrust: 'manual',
        webCertificateFingerprint: 'fingerprint', webCaFile: 'private-ca.pem',
        tunnelPublicKey: 'key', reportRelayPort: 18080, relayBinding: { target: 'tunnel@localhost', platform: 'Linux' },
        revoked: true, relayKeyRemovalPending: true, revokedTokenHash: 'b'.repeat(64), resetTokenHash: 'c'.repeat(64),
        enrollmentPending: false, accessPending: false
    };
    const contents = '\uFEFF' + JSON.stringify([original]);
    fs.writeFileSync(file, contents);
    fs.writeFileSync(file + '.addresses.json', JSON.stringify({ lab: { ip: '192.168.10.20' } }));
    assert.deepEqual(registry.initialize(file, () => {}), { imported: true, count: 1 });
    assert.deepEqual(registry.get('lab'), { ...original, enrollmentTags: null });
    assert.deepEqual(registry.addresses().map(row => ({ ...row })), [{ gateway_id: 'lab', ip: '192.168.10.20' }]);
    assert.equal(fs.readFileSync(file, 'utf8'), contents);
    const edited = { ...original, label: 'Updated', webTrustedHost: undefined, revoked: false };
    registry.replace(edited);
    const second = new GatewayRegistry(store.db);
    assert.equal(second.initialize(file, () => { throw new Error('Must not reimport'); }).imported, false);
    assert.equal(second.get('lab').label, 'Updated');
    assert.equal(Object.hasOwn(second.get('lab'), 'webTrustedHost'), false);
    assert.equal(second.search('192.168.10.20').total, 1);
    second.remove('lab');
    second.initialize(file, () => {});
    assert.equal(second.get('lab'), undefined);
    assert.deepEqual(second.addresses(), []);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM gateway_ports').get().count, 0);
});

test('failed migration rolls back records, addresses and the initialization marker', t => {
    const { registry, file } = fixture(t);
    fs.writeFileSync(file, JSON.stringify([gateway(), gateway('conflict', 10001)]));
    assert.throws(() => registry.initialize(file, () => {}), /UNIQUE/);
    assert.deepEqual(registry.all(), []);
    assert.equal(registry.initialized(), false);
    fs.writeFileSync(file, JSON.stringify([gateway()]));
    fs.writeFileSync(file + '.addresses.json', '{invalid');
    assert.throws(() => registry.initialize(file, () => {}), SyntaxError);
    assert.deepEqual(registry.all(), []);
    assert.equal(registry.initialized(), false);
    fs.unlinkSync(file + '.addresses.json');
    assert.equal(registry.initialize(file, () => {}).count, 1);
    assert.throws(() => registry.add(gateway('another', 10002)), /UNIQUE/);
    assert.equal(registry.get('another'), undefined);
});

test('upgrading public IP reports preserves legacy addresses and persists observation times', t => {
    const { registry, store } = fixture(t);
    const original = { ...gateway(), publicIpv4: '8.8.8.8', publicIpv6: null, webCertificateFingerprint: null,
        accessTags: ['Current access'] };
    registry.add(original);
    store.db.exec(`
        ALTER TABLE gateways DROP COLUMN public_ipv4_observed_at;
        ALTER TABLE gateways DROP COLUMN public_ipv6_observed_at;
        ALTER TABLE gateways DROP COLUMN enrollment_tags;
        PRAGMA user_version = 3;
    `);
    store.db.close();
    store.db = openDatabase(store.directory).db;
    const upgraded = new GatewayRegistry(store.db);
    assert.deepEqual(upgraded.get('lab'), { ...original, enrollmentTags: null });
    const observed = { ...original, publicIpv4ObservedAt: Date.now(), enrollmentTags: null };
    upgraded.replace(observed);
    store.db.close();
    store.db = openDatabase(store.directory).db;
    assert.deepEqual(new GatewayRegistry(store.db).get('lab'), observed);
});

test('first enrollment tag snapshots survive access edits and re-enrollment', t => {
    const { registry, store } = fixture(t);
    const tagged = { ...gateway(), accessTags: ['North'], enrollmentTags: [' North ', 'North'] };
    registry.add(tagged);
    assert.deepEqual(registry.get('lab').enrollmentTags, ['North']);
    registry.replace({ ...gateway(), accessTags: ['Operations'] });
    registry.replace({ ...gateway(), accessTags: ['Operations'], enrollmentTags: ['New bundle'] });

    const pending = gateway('pending', 10100);
    registry.add(pending);
    assert.equal(registry.get('pending').enrollmentTags, null);
    registry.replace({ ...pending, enrollmentTags: [] });
    registry.replace({ ...pending, enrollmentTags: ['New bundle'] });

    store.db.close();
    store.db = openDatabase(store.directory).db;
    const reopened = new GatewayRegistry(store.db);
    assert.deepEqual(reopened.get('lab').enrollmentTags, ['North']);
    assert.deepEqual(reopened.get('lab').accessTags, ['Operations']);
    assert.deepEqual(reopened.get('pending').enrollmentTags, []);
});

test('database search is bounded, literal, stable and refreshed by identity, label and address changes', t => {
    const { registry, file } = fixture(t);
    const rows = Array.from({ length: 125 }, (_, i) => gateway('gateway-' + String(i).padStart(3, '0'), 10000 + i * 3));
    rows[0].revoked = true;
    rows[1].revoked = true;
    rows[1].relayKeyRemovalPending = true;
    rows[2].label = 'Percent %_ Gateway';
    rows[2].publicIpv6 = '2001:4860:4860::8888';
    rows[3].accessPending = true;
    rows[119].accessTags = ['Branch A', 'Production'];
    rows[120].accessTags = ['Branch B'];
    rows[121].accessTags = ['branch a'];
    fs.writeFileSync(file, JSON.stringify(rows));
    registry.initialize(file, () => {});
    const first = registry.search('');
    assert.equal(Object.hasOwn(registry.get('gateway-003'), 'publicIpv4'), false);
    const second = registry.search('', 2);
    assert.equal(first.total, 124);
    assert.equal(first.ids.length, 50);
    assert.equal(first.pageCount, 3);
    assert.equal(second.ids.length, 50);
    assert.equal(new Set([...first.ids, ...second.ids]).size, 100);
    assert.equal(registry.search('', 999999).ids.length, 24);
    assert.deepEqual(registry.search('', 2, ['Branch A', 'Branch B']), {
        ids: ['gateway-119', 'gateway-120'], total: 2, page: 1, pageCount: 1
    });
    assert.equal(registry.search('', 1, []).total, 0);
    assert.deepEqual(registry.search('', 1, ['Production']).ids, ['gateway-119']);
    const { accessTags, ...withoutTags } = rows[119];
    registry.replace({ ...withoutTags, label: 'New branch label' });
    assert.deepEqual(registry.get('gateway-119').accessTags, accessTags);
    registry.replace({ ...withoutTags, accessTags: [] });
    assert.equal(registry.search('', 1, ['Production']).total, 0);
    assert.deepEqual(registry.search('%_').ids, ['gateway-002']);
    assert.equal(registry.search("' OR 1=1 --").total, 0);
    assert.deepEqual(registry.search('[2001:4860:4860:0:0:0:0:8888]').ids, ['gateway-002']);
    const changed = { ...rows[2], label: 'New Label', hostname: 'branch.example.net', publicIpv6: null };
    registry.replace(changed);
    assert.equal(registry.get('gateway-002').publicIpv6, null);
    registry.saveAddress(changed, '192.168.20.40');
    assert.equal(registry.search('%_').total, 0);
    assert.deepEqual(registry.search('NEW LABEL').ids, ['gateway-002']);
    assert.deepEqual(registry.search('branch.example').ids, ['gateway-002']);
    assert.deepEqual(registry.search('192.168.20.40').ids, ['gateway-002']);
    registry.saveAddress(changed, '192.168.20.41');
    assert.equal(registry.search('192.168.20.40').total, 0);
    assert.equal(registry.search('2001:4860').total, 0);
});

test('search finds current and original tags without treating them as access grants', t => {
    const { registry, store } = fixture(t);
    registry.add({ ...gateway(), accessTags: ['Field München', 'Percent %_'], enrollmentTags: ['Legacy Ünicode'] });
    registry.add({ ...gateway('other', 10100), accessTags: ['Operations'], enrollmentTags: ['Field München'] });
    assert.deepEqual(registry.search('MÜNCHEN').ids, ['lab', 'other']);
    assert.deepEqual(registry.search('LEGACY ÜNICODE').ids, ['lab']);
    assert.deepEqual(registry.search('%_').ids, ['lab']);
    assert.deepEqual(registry.search('mÜnchen', 2, ['Field München']), { ids: ['lab'], total: 1, page: 1, pageCount: 1 });
    assert.deepEqual(registry.search('mÜnchen', 1, ['field münchen']).ids, []);
    assert.deepEqual(registry.search('field München Percent').ids, []);

    registry.replace({ ...registry.get('lab'), accessTags: ['Operations'] });
    registry.saveAddress(registry.get('lab'), '192.168.10.20');
    store.db.close();
    store.db = openDatabase(store.directory).db;
    const reopened = new GatewayRegistry(store.db);
    assert.deepEqual(reopened.search('münchen').ids, ['other']);
    assert.deepEqual(reopened.search('operations').ids, ['lab', 'other']);
    assert.deepEqual(reopened.search('LEGACY ÜNICODE', 1, ['Operations']).ids, ['lab']);
    assert.deepEqual(reopened.search('LEGACY ÜNICODE', 1, ['Legacy Ünicode']).ids, []);
});

test('fresh installations need no JSON file and do not import files introduced later', t => {
    const { registry, file } = fixture(t);
    assert.throws(() => registry.initialize(file, () => {}, true), /does not exist/);
    assert.equal(registry.initialized(), false);
    assert.deepEqual(registry.initialize(file, () => {}), { imported: false, count: 0 });
    fs.writeFileSync(file, JSON.stringify([gateway()]));
    registry.initialize(file, () => {});
    assert.deepEqual(registry.all(), []);
});
