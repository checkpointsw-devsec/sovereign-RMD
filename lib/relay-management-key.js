'use strict';

// The portal's own SSH key for signing in to the relay tunnel account. Using it instead of a password lets the
// relay disable password authentication. The private key is stored AES-256-GCM encrypted in the portal database.
const { utils } = require('ssh2');
const { loadOrCreateKey, loadKey, encryptSecret, decryptSecret } = require('./portal-database');

function relayKeyRecord(db) {
    return db.prepare('SELECT public_key, created_at FROM relay_management_key WHERE id = 1').get();
}

async function ensureRelayKey(store) {
    const existing = relayKeyRecord(store.db);
    if (existing) return existing;
    const pair = utils.generateKeyPairSync('ed25519', { comment: 'gateway-access-portal' });
    const encrypted = encryptSecret(await loadOrCreateKey(store.directory), pair.private);
    store.db.prepare(`INSERT OR IGNORE INTO relay_management_key (id, private_key, public_key, created_at)
        VALUES (1, ?, ?, ?)`).run(encrypted, pair.public.trim(), Date.now());
    return relayKeyRecord(store.db);
}

function relayPrivateKey(store) {
    const row = store.db.prepare('SELECT private_key FROM relay_management_key WHERE id = 1').get();
    if (!row) throw new Error('Generate the portal relay sign-in key in Enrollment settings first.');
    return decryptSecret(loadKey(store.directory), row.private_key);
}

module.exports = { relayKeyRecord, ensureRelayKey, relayPrivateKey };
