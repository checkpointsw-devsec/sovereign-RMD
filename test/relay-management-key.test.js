'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { utils } = require('ssh2');
const { encryptSecret, loadOrCreateKey, openDatabase } = require('../lib/portal-database');
const { ensureRelayKey, relayPrivateKey } = require('../lib/relay-management-key');

function leadingZeroPair(t) {
    // Fixed synthetic seed whose Ed25519 public key starts with 0x00.
    const seed = Buffer.alloc(32);
    seed.writeUInt32BE(135);
    const privateKey = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
    const publicKey = crypto.createPublicKey({ key: privateKey, type: 'pkcs8', format: 'der' })
        .export({ type: 'spki', format: 'der' });
    assert.equal(publicKey.at(-32), 0);

    // Give the dependency this exact key instead of waiting for a random key with the same edge case.
    const generator = require.resolve('ssh2/lib/keygen');
    const cached = require.cache[generator];
    const stub = t.mock.method(crypto, 'generateKeyPairSync', () => ({ publicKey, privateKey }));
    delete require.cache[generator];
    try {
        return require(generator).generateKeyPairSync('ed25519', { comment: 'synthetic leading zero' });
    } finally {
        stub.mock.restore();
        require.cache[generator] = cached;
    }
}

test('rejects truncated Ed25519 relay keys and replaces them only on explicit repair', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-key-validation-'));
    const store = openDatabase(directory);
    t.after(() => {
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const truncated = leadingZeroPair(t);
    assert.ok(utils.parseKey(truncated.public) instanceof Error);
    assert.ok(utils.parseKey(truncated.private) instanceof Error);

    const fixture = 'ssh2/test/fixtures/keyParser/openssh_new_ed25519';
    const valid = {
        public: fs.readFileSync(require.resolve(fixture + '.pub'), 'utf8'),
        private: fs.readFileSync(require.resolve(fixture), 'utf8')
    };
    const generate = t.mock.method(utils, 'generateKeyPairSync', () => truncated);
    await assert.rejects(ensureRelayKey(store), /after eight attempts/);
    assert.equal(store.db.prepare('SELECT id FROM relay_management_key').get(), undefined);

    generate.mock.mockImplementation(() => valid);
    generate.mock.mockImplementationOnce(() => truncated);
    const before = generate.mock.callCount();
    const healthy = await ensureRelayKey(store);
    assert.equal(generate.mock.callCount() - before, 2);
    assert.equal(healthy.public_key, valid.public.trim());

    const encrypted = encryptSecret(await loadOrCreateKey(directory), truncated.private);
    store.db.prepare('UPDATE relay_management_key SET private_key = ?, public_key = ? WHERE id = 1')
        .run(encrypted, truncated.public);
    assert.throws(() => relayPrivateKey(store), /repair-relay-key/);
    await assert.rejects(ensureRelayKey(store), /repair-relay-key/);
    assert.equal(store.db.prepare('SELECT public_key FROM relay_management_key').get().public_key, truncated.public);
    assert.equal((await ensureRelayKey(store, { replaceInvalid: true })).public_key, healthy.public_key);
    assert.equal(relayPrivateKey(store), valid.private);
    assert.deepEqual(await ensureRelayKey(store, { replaceInvalid: true }), await ensureRelayKey(store));
});
