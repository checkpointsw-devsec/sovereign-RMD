'use strict';

// The portal's own SSH key for signing in to the relay tunnel account. Using it instead of a password lets the
// relay disable password authentication. The private key is stored AES-256-GCM encrypted in the portal database.
const crypto = require('node:crypto');
const { utils } = require('ssh2');
const { loadOrCreateKey, loadKey, encryptSecret, decryptSecret } = require('./portal-database');

function relayKeyRecord(db) {
    return db.prepare('SELECT public_key, created_at FROM relay_management_key WHERE id = 1').get();
}

function matchesPair(privateSource, publicSource) {
    const privateKey = utils.parseKey(privateSource);
    const publicKey = utils.parseKey(publicSource);
    if (privateKey.type !== 'ssh-ed25519' || !privateKey.isPrivateKey() ||
        publicKey.type !== 'ssh-ed25519' || publicKey.isPrivateKey() ||
        !privateKey.getPublicSSH().equals(publicKey.getPublicSSH())) return false;
    const message = Buffer.from('gateway-access-portal relay key validation');
    const signature = privateKey.sign(message);
    return Buffer.isBuffer(signature) && publicKey.verify(message, signature) === true;
}

function readRelayKey(store) {
    return store.db.prepare('SELECT private_key, public_key FROM relay_management_key WHERE id = 1').get();
}

function checkedPrivateKey(store, row) {
    const privateKey = decryptSecret(loadKey(store.directory), row.private_key);
    if (!matchesPair(privateKey, row.public_key)) {
        const error = new Error('The saved portal relay SSH key is malformed or mismatched. Run ' +
            'node Configure-Enrollment.js repair-relay-key, install the printed public key on the relay, and restart the portal.');
        error.code = 'ERR_INVALID_RELAY_KEY';
        throw error;
    }
    return privateKey;
}

function sshString(value) {
    const bytes = typeof value === 'string' ? Buffer.from(value) : value;
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return Buffer.concat([length, bytes]);
}

function generateRelayKey() {
    const type = 'ssh-ed25519';
    const comment = 'gateway-access-portal';
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    const { x, d } = privateKey.export({ format: 'jwk' });
    // Ed25519 uses fixed-width byte strings, so leading zeros must be preserved.
    const publicBytes = Buffer.from(x, 'base64url');
    const seed = Buffer.from(d, 'base64url');
    const publicBlob = Buffer.concat([sshString(type), sshString(publicBytes)]);
    const check = crypto.randomBytes(4);
    const privateBlob = Buffer.concat([
        check, check, publicBlob, sshString(Buffer.concat([seed, publicBytes])), sshString(comment)
    ]);
    // OpenSSH uses 8-byte blocks for the "none" cipher.
    const paddingLength = (8 - privateBlob.length % 8) % 8;
    const padding = Buffer.from([1, 2, 3, 4, 5, 6, 7]).subarray(0, paddingLength);
    const encoded = Buffer.concat([
        Buffer.from('openssh-key-v1\0'),
        sshString('none'), sshString('none'), sshString(''),
        Buffer.from([0, 0, 0, 1]), // One key.
        sshString(publicBlob), sshString(Buffer.concat([privateBlob, padding]))
    ]).toString('base64').match(/.{1,70}/g).join('\n');
    const pair = {
        private: `-----BEGIN OPENSSH PRIVATE KEY-----\n${encoded}\n-----END OPENSSH PRIVATE KEY-----\n`,
        public: `${type} ${publicBlob.toString('base64')} ${comment}`
    };
    if (!matchesPair(pair.private, pair.public)) throw new Error('Could not generate a valid portal relay SSH key.');
    return pair;
}

async function ensureRelayKey(store, { replaceInvalid = false } = {}) {
    const existing = readRelayKey(store);
    if (existing) {
        try {
            checkedPrivateKey(store, existing);
            return relayKeyRecord(store.db);
        } catch (error) {
            if (!replaceInvalid || error.code !== 'ERR_INVALID_RELAY_KEY') throw error;
        }
    }
    const pair = generateRelayKey();
    const encrypted = encryptSecret(await loadOrCreateKey(store.directory), pair.private);
    const values = [encrypted, pair.public.trim(), Date.now()];
    if (existing) {
        store.db.prepare(`UPDATE relay_management_key SET private_key = ?, public_key = ?, created_at = ?
            WHERE id = 1 AND private_key = ? AND public_key = ?`).run(...values, existing.private_key, existing.public_key);
    } else {
        store.db.prepare(`INSERT OR IGNORE INTO relay_management_key (id, private_key, public_key, created_at)
            VALUES (1, ?, ?, ?)`).run(...values);
    }
    relayPrivateKey(store);
    return relayKeyRecord(store.db);
}

function relayPrivateKey(store) {
    const row = readRelayKey(store);
    if (!row) throw new Error('Generate the portal relay sign-in key in Enrollment settings first.');
    return checkedPrivateKey(store, row);
}

module.exports = { relayKeyRecord, ensureRelayKey, relayPrivateKey };
