'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { utils } = require('ssh2');
const { encryptSecret, loadOrCreateKey, openDatabase } = require('../lib/portal-database');
const { ensureRelayKey, relayPrivateKey } = require('../lib/relay-management-key');

function temporaryStore(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-key-validation-'));
    const store = openDatabase(directory);
    t.after(() => {
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    return store;
}

test('encodes a leading-zero Ed25519 relay key in one attempt for ssh2 and OpenSSH', async t => {
    const store = temporaryStore(t);
    // Fixed synthetic seed whose Ed25519 public key starts with 0x00.
    const seed = Buffer.alloc(32);
    seed.writeUInt32BE(135);
    const privateKey = crypto.createPrivateKey({
        key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
        type: 'pkcs8',
        format: 'der'
    });
    const publicKey = crypto.createPublicKey(privateKey);
    const publicBytes = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
    assert.equal(publicBytes[0], 0);
    const generate = t.mock.method(crypto, 'generateKeyPairSync', () => ({ publicKey, privateKey }));

    const record = await ensureRelayKey(store);
    assert.equal(generate.mock.callCount(), 1);
    assert.match(record.public_key, /^ssh-ed25519 [A-Za-z0-9+/]{68} gateway-access-portal$/);
    assert.deepEqual(utils.parseKey(record.public_key).getPublicSSH().subarray(-32), publicBytes);

    const identity = path.join(store.directory, 'identity');
    fs.writeFileSync(identity, relayPrivateKey(store), { mode: 0o600 });
    const derivedPublicKey = execFileSync('ssh-keygen', ['-y', '-P', '', '-f', identity], { encoding: 'utf8' });
    assert.equal(derivedPublicKey.trim().split(' ').slice(0, 2).join(' '),
        record.public_key.split(' ').slice(0, 2).join(' '));
});

test('keeps valid stored relay keys and replaces malformed records only on explicit repair', async t => {
    const store = temporaryStore(t);
    const fixture = 'ssh2/test/fixtures/keyParser/openssh_new_ed25519';
    const publicKey = fs.readFileSync(require.resolve(fixture + '.pub'), 'utf8').trim();
    const privateKey = fs.readFileSync(require.resolve(fixture), 'utf8');
    const encrypted = encryptSecret(await loadOrCreateKey(store.directory), privateKey);
    store.db.prepare('INSERT INTO relay_management_key (id, private_key, public_key, created_at) VALUES (1, ?, ?, 1)')
        .run(encrypted, publicKey);
    assert.equal((await ensureRelayKey(store)).public_key, publicKey);
    assert.equal(relayPrivateKey(store), privateKey);

    const [type, base64] = publicKey.split(' ');
    const truncated = Buffer.from(base64, 'base64').subarray(0, -1);
    const malformedPublicKey = `${type} ${truncated.toString('base64')}`;
    store.db.prepare('UPDATE relay_management_key SET public_key = ? WHERE id = 1').run(malformedPublicKey);
    assert.throws(() => relayPrivateKey(store), /repair-relay-key/);
    await assert.rejects(ensureRelayKey(store), /repair-relay-key/);
    assert.equal(store.db.prepare('SELECT public_key FROM relay_management_key').get().public_key, malformedPublicKey);

    const repaired = await ensureRelayKey(store, { replaceInvalid: true });
    assert.notEqual(repaired.public_key, publicKey);
    assert.deepEqual(await ensureRelayKey(store), repaired);
    assert.deepEqual(await ensureRelayKey(store, { replaceInvalid: true }), repaired);
});
