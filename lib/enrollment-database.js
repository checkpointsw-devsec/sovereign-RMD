'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { loadOrCreateKey, encryptSecret, decryptSecret, loadKey } = require('./portal-database');
const { readEnrollmentConfig, createEnrollmentConfig } = require('./enrollment');
const { saveAutomaticSettings } = require('./automatic-enrollment');
const { relayPrivateKey } = require('./relay-management-key');
const { HttpError } = require('./http-safety');
const { normalizeAccessTags, readAccessTags } = require('./access-tags');

function profileSettings(row) {
    return {
        name: row.name, webHost: row.web_host, webPort: row.web_port, browserPort: row.browser_port,
        webTunnelPort: row.web_tunnel_port, sshTunnelPort: row.ssh_tunnel_port,
        reportRelayPort: row.report_relay_port, ...(row.web_ca_file ? { webCaFile: row.web_ca_file } : {}),
        tokenHash: row.token_hash, accessTags: readAccessTags(row.access_tags)
    };
}

function saveProfile(db, id, profile) {
    const tags = profile.accessTags === undefined ? null : JSON.stringify(normalizeAccessTags(profile.accessTags));
    const result = db.prepare(`INSERT INTO enrollment_profiles
        (id, name, web_host, web_port, browser_port, web_tunnel_port, ssh_tunnel_port, report_relay_port,
            web_ca_file, token_hash, access_tags)
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, '[]')
        WHERE EXISTS (SELECT 1 FROM enrollment_profiles WHERE id = ?)
            OR NOT EXISTS (SELECT 1 FROM enrollment_profiles WHERE lower(id) = lower(?))
        ON CONFLICT(id) DO UPDATE SET name=excluded.name, web_host=excluded.web_host, web_port=excluded.web_port,
        browser_port=excluded.browser_port, web_tunnel_port=excluded.web_tunnel_port,
        ssh_tunnel_port=excluded.ssh_tunnel_port, report_relay_port=excluded.report_relay_port,
        web_ca_file=excluded.web_ca_file, access_tags=COALESCE(?, enrollment_profiles.access_tags)`)
        .run(id, profile.name ?? null, profile.webHost ?? null,
        profile.webPort ?? null, profile.browserPort ?? null, profile.webTunnelPort ?? null,
        profile.sshTunnelPort ?? null, profile.reportRelayPort ?? null, profile.webCaFile ?? null,
        profile.tokenHash ?? null, tags, id, id, tags);
    if (!result.changes) throw new HttpError(409, 'Gateway IDs must be unique regardless of case.');
}

async function saveSettings(store, input, authorized = () => true) {
    const previous = store.db.prepare('SELECT * FROM enrollment_settings WHERE id = 1').get();
    const keyAuth = input.relay.auth === 'key';
    if (input.relay.auth !== undefined && !['key', 'password'].includes(input.relay.auth)) {
        throw new Error('Choose password or portal key relay sign-in.');
    }
    // Key sign-in discards any stored relay password, so no unused secret is kept.
    const password = keyAuth ? '' : input.relay.password || (previous && previous.relay_auth !== 'key'
        ? decryptSecret(loadKey(store.directory), previous.relay_password) : '');
    const relayCredential = keyAuth ? { privateKey: relayPrivateKey(store) } : { password };
    const fields = [input.tlsCertFile, input.tlsKeyFile, input.relay.hostPublicKeyFile];
    if (fields.some(value => typeof value !== 'string' || !path.isAbsolute(value)) ||
        (input.enrollmentCaFile && !path.isAbsolute(input.enrollmentCaFile))) {
        throw new Error('Use absolute paths for enrollment certificates and the relay host key.');
    }
    const rows = store.db.prepare('SELECT * FROM enrollment_profiles').all();
    const gateways = Object.fromEntries(rows.map(row => [row.id, profileSettings(row)]));
    const { password: _supplied, auth: _auth, ...relay } = input.relay;
    createEnrollmentConfig({ ...input, relay: { ...relay, ...relayCredential }, gateways }, store.directory);
    if (input.enrollmentCaFile) fs.accessSync(input.enrollmentCaFile, fs.constants.R_OK);
    const key = await loadOrCreateKey(store.directory);
    if (!authorized()) throw new Error('Your session has ended.');
    store.db.exec('BEGIN IMMEDIATE');
    try {
        store.db.prepare(`INSERT INTO enrollment_settings
        (id, listen_host, port, tls_cert_file, tls_key_file, enrollment_ca_file, relay_platform, relay_target,
         relay_host_public_key_file, relay_password, relay_auth) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET listen_host=excluded.listen_host, port=excluded.port,
        tls_cert_file=excluded.tls_cert_file, tls_key_file=excluded.tls_key_file,
        enrollment_ca_file=excluded.enrollment_ca_file, relay_platform=excluded.relay_platform,
        relay_target=excluded.relay_target, relay_host_public_key_file=excluded.relay_host_public_key_file,
        relay_password=excluded.relay_password, relay_auth=excluded.relay_auth`)
        .run(input.listenHost, input.port, input.tlsCertFile, input.tlsKeyFile, input.enrollmentCaFile || null,
            input.relay.platform, input.relay.target, input.relay.hostPublicKeyFile, encryptSecret(key, password),
            keyAuth ? 'key' : 'password');
        if (input.automatic) saveAutomaticSettings(store.db, input.automatic);
        store.db.exec('COMMIT');
    } catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
}

async function importEnrollment(store, file) {
    if (store.db.prepare('SELECT 1 FROM enrollment_settings WHERE id = 1').get() ||
        store.db.prepare('SELECT 1 FROM enrollment_profiles LIMIT 1').get()) {
        throw new Error('Enrollment settings already exist in the database; import was not performed.');
    }
    const validated = readEnrollmentConfig(file);
    const raw = JSON.parse(fs.readFileSync(validated.file, 'utf8').replace(/^\uFEFF/, ''));
    const directory = path.dirname(validated.file);
    const absolute = value => path.resolve(directory, value);
    const settings = {
        listenHost: validated.listenHost, port: validated.port,
        tlsCertFile: absolute(raw.tlsCertFile), tlsKeyFile: absolute(raw.tlsKeyFile),
        enrollmentCaFile: fs.existsSync(path.join(directory, 'enrollment-ca.pem'))
            ? path.join(directory, 'enrollment-ca.pem') : '',
        relay: { platform: raw.relay.platform, target: raw.relay.target,
            hostPublicKeyFile: absolute(raw.relay.hostPublicKeyFile), password: raw.relay.password }
    };
    const key = await loadOrCreateKey(store.directory);
    store.db.exec('BEGIN IMMEDIATE');
    try {
        if (store.db.prepare('SELECT 1 FROM enrollment_settings WHERE id = 1').get() ||
            store.db.prepare('SELECT 1 FROM enrollment_profiles LIMIT 1').get()) {
            throw new Error('Enrollment settings already exist in the database; import was not performed.');
        }
        store.db.prepare(`INSERT INTO enrollment_settings
            (id, listen_host, port, tls_cert_file, tls_key_file, enrollment_ca_file, relay_platform, relay_target,
             relay_host_public_key_file, relay_password) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
            .run(settings.listenHost, settings.port, settings.tlsCertFile, settings.tlsKeyFile,
                settings.enrollmentCaFile || null, settings.relay.platform, settings.relay.target,
                settings.relay.hostPublicKeyFile, encryptSecret(key, settings.relay.password));
        for (const [id, profile] of validated.profiles) {
            saveProfile(store.db, id, { ...profile.settings, tokenHash: profile.tokenHash?.toString('hex') });
        }
        store.db.exec('COMMIT');
    } catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
    return validated.profiles.size;
}

module.exports = { profileSettings, saveProfile, saveSettings, importEnrollment };
