'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { randomBytes, scrypt, timingSafeEqual, createCipheriv, createDecipheriv } = require('node:crypto');
const { promisify } = require('node:util');
const { writePrivateFile } = require('./enrollment-config-store');

const derive = promisify(scrypt);
const usernamePattern = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const kdfOptions = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function dataDirectory() {
    return path.resolve(process.env.GATEWAY_DATA_DIR || path.join(__dirname, '..', 'data'));
}

function openDatabase(directory = dataDirectory()) {
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const databasePath = path.join(directory, 'portal.sqlite3');
    try {
        const fd = fs.openSync(databasePath, 'wx', 0o600);
        fs.closeSync(fd);
    } catch (error) {
        if (error.code !== 'EEXIST') throw error;
    }
    const databaseStat = fs.lstatSync(databasePath);
    if (!databaseStat.isFile()) throw new Error('The portal database must be a regular file.');
    if (process.platform !== 'win32' && (databaseStat.mode & 0o077)) {
        throw new Error('Restrict portal.sqlite3 permissions to the portal account (mode 0600).');
    }
    const db = new DatabaseSync(databasePath);
    db.exec(`
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;
        PRAGMA journal_mode = WAL;
    `);
    migrate(db);
    return { db, directory };
}

// Numbered schema migrations. Each runs once, inside a transaction, and advances PRAGMA user_version.
// Never edit a released migration; append a new one instead.
const migrations = [
    // 1: baseline schema (databases created before numbered migrations also pass through here safely).
    db => {
        db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY, salt BLOB NOT NULL, password_hash BLOB NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'operator')),
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1))
        );
        CREATE TABLE IF NOT EXISTS enrollment_settings (
            id INTEGER PRIMARY KEY CHECK(id = 1), listen_host TEXT NOT NULL, port INTEGER NOT NULL,
            tls_cert_file TEXT NOT NULL, tls_key_file TEXT NOT NULL, enrollment_ca_file TEXT,
            relay_platform TEXT NOT NULL, relay_target TEXT NOT NULL, relay_host_public_key_file TEXT NOT NULL,
            relay_password BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS enrollment_profiles (
            id TEXT PRIMARY KEY, name TEXT, web_host TEXT, web_port INTEGER, browser_port INTEGER,
            web_tunnel_port INTEGER, ssh_tunnel_port INTEGER, report_relay_port INTEGER,
            web_ca_file TEXT, token_hash TEXT UNIQUE
        );
        CREATE TABLE IF NOT EXISTS gateways (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, label TEXT, web_host TEXT NOT NULL,
            web_port INTEGER NOT NULL, browser_port INTEGER NOT NULL,
            web_tunnel_port INTEGER NOT NULL, ssh_tunnel_port INTEGER NOT NULL,
            ssh_fingerprint TEXT NOT NULL, address_token_hash TEXT, tunnel_public_key TEXT UNIQUE,
            report_relay_port INTEGER, hostname TEXT, public_ipv4 TEXT, public_ipv6 TEXT,
            public_ipv4_reported INTEGER NOT NULL, public_ipv6_reported INTEGER NOT NULL,
            web_https_port INTEGER, web_certificate_fingerprint TEXT, web_ca_file TEXT,
            web_trusted_certificate TEXT, web_trusted_host TEXT, web_certificate_trust TEXT,
            relay_binding TEXT, enrollment_pending INTEGER, access_pending INTEGER, revoked INTEGER,
            relay_key_removal_pending INTEGER, revoked_token_hash TEXT, reset_token_hash TEXT,
            search_terms TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS gateway_ports (
            port INTEGER PRIMARY KEY CHECK(port BETWEEN 1 AND 65535),
            gateway_id TEXT NOT NULL REFERENCES gateways(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS gateway_ports_gateway ON gateway_ports(gateway_id);
        CREATE TABLE IF NOT EXISTS gateway_addresses (
            gateway_id TEXT PRIMARY KEY REFERENCES gateways(id) ON DELETE CASCADE, ip TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS registry_migrations (name TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS automatic_enrollment (
            id INTEGER PRIMARY KEY CHECK(id = 1), enabled INTEGER NOT NULL DEFAULT 0,
            identity_mode TEXT NOT NULL DEFAULT 'interface-mac', interface_name TEXT NOT NULL DEFAULT 'Mgmt',
            port_start INTEGER NOT NULL DEFAULT 10000, port_end INTEGER NOT NULL DEFAULT 65000,
            next_port INTEGER NOT NULL DEFAULT 10000, web_host TEXT NOT NULL DEFAULT 'localhost',
            web_port INTEGER NOT NULL DEFAULT 443, token_hash TEXT,
            allow_reenrollment INTEGER NOT NULL DEFAULT 0 CHECK(allow_reenrollment IN (0, 1))
        );
        INSERT OR IGNORE INTO automatic_enrollment (id) VALUES (1);
        CREATE TABLE IF NOT EXISTS automatic_enrollment_devices (
            tunnel_public_key TEXT PRIMARY KEY,
            gateway_id TEXT NOT NULL UNIQUE REFERENCES enrollment_profiles(id)
        );
        `);
        if (!columns(db, 'automatic_enrollment').includes('allow_reenrollment')) {
            db.exec('ALTER TABLE automatic_enrollment ADD COLUMN allow_reenrollment INTEGER NOT NULL DEFAULT 0 CHECK(allow_reenrollment IN (0, 1))');
        }
    },
    // 2: MFA, audit log, scoped API tokens, expiring global bundles and key-based relay sign-in.
    db => {
        const addColumn = (table, column, definition) => {
            if (!columns(db, table).includes(column)) db.exec('ALTER TABLE ' + table + ' ADD COLUMN ' + column + ' ' + definition);
        };
        addColumn('users', 'totp_secret', 'BLOB');
        addColumn('users', 'totp_last_step', 'INTEGER');
        addColumn('automatic_enrollment', 'token_expires_at', 'INTEGER');
        addColumn('enrollment_settings', 'relay_auth', "TEXT NOT NULL DEFAULT 'password' CHECK(relay_auth IN ('password', 'key'))");
        db.exec(`
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT, event TEXT NOT NULL,
                gateway_id TEXT, detail TEXT, source TEXT
            );
            CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
            CREATE TABLE IF NOT EXISTS api_tokens (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
                scopes TEXT NOT NULL, created_at INTEGER NOT NULL, created_by TEXT NOT NULL,
                expires_at INTEGER, last_used_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS relay_management_key (
                id INTEGER PRIMARY KEY CHECK(id = 1), private_key BLOB NOT NULL, public_key TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
        `);
    },
    // 3: per-gateway status (last lease, tunnel state, enrollment outcome) and alert delivery settings.
    db => {
        db.exec(`
            CREATE TABLE IF NOT EXISTS gateway_status (
                id TEXT PRIMARY KEY, last_lease_at INTEGER, tunnel_up INTEGER, tunnel_since INTEGER,
                down_alerted INTEGER NOT NULL DEFAULT 0, enrollment_event TEXT, enrollment_at INTEGER, enrollment_error TEXT
            );
            CREATE TABLE IF NOT EXISTS alert_settings (
                id INTEGER PRIMARY KEY CHECK(id = 1), config TEXT NOT NULL DEFAULT '{}',
                webhook_token BLOB, smtp_password BLOB
            );
            INSERT OR IGNORE INTO alert_settings (id) VALUES (1);
        `);
    },
    // 4: keep the time each public IP was observed independently of lease renewal.
    db => {
        const existing = columns(db, 'gateways');
        for (const column of ['public_ipv4_observed_at', 'public_ipv6_observed_at']) {
            if (!existing.includes(column)) {
                db.exec(`ALTER TABLE gateways ADD COLUMN ${column} INTEGER
                    CHECK (${column} IS NULL OR (typeof(${column}) = 'integer' AND ${column} BETWEEN 1 AND 8640000000000000))`);
            }
        }
    },
    // 5: tagged gateway access for viewer accounts and enrollment packages.
    db => {
        if (!columns(db, 'users').includes('access_tags')) {
            db.exec(`
                CREATE TABLE users_with_access_tags (
                    username TEXT PRIMARY KEY, salt BLOB NOT NULL, password_hash BLOB NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'viewer')),
                    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
                    totp_secret BLOB, totp_last_step INTEGER,
                    access_tags TEXT NOT NULL DEFAULT '[]' CHECK(json_type(access_tags) = 'array')
                );
                INSERT INTO users_with_access_tags (username, salt, password_hash, role, enabled, totp_secret, totp_last_step)
                    SELECT username, salt, password_hash, role, enabled, totp_secret, totp_last_step FROM users;
                DROP TABLE users;
                ALTER TABLE users_with_access_tags RENAME TO users;
            `);
        }
        for (const table of ['gateways', 'enrollment_profiles', 'automatic_enrollment']) {
            if (!columns(db, table).includes('access_tags')) {
                db.exec(`ALTER TABLE ${table} ADD COLUMN access_tags TEXT NOT NULL DEFAULT '[]'
                    CHECK(json_type(access_tags) = 'array')`);
            }
        }
    },
    // 6: group access tags and persistent user membership.
    db => {
        db.exec(`
            CREATE TABLE IF NOT EXISTS portal_groups (
                name TEXT NOT NULL PRIMARY KEY,
                access_tags TEXT NOT NULL DEFAULT '[]' CHECK(json_type(access_tags) = 'array')
            );
            CREATE TABLE IF NOT EXISTS group_memberships (
                group_name TEXT NOT NULL REFERENCES portal_groups(name) ON UPDATE CASCADE ON DELETE CASCADE,
                username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                PRIMARY KEY (group_name, username)
            );
            CREATE INDEX IF NOT EXISTS group_memberships_user ON group_memberships(username, group_name);
        `);
    },
    // 7: two account roles with group role grants and explicit legacy gateway access.
    db => {
        if (columns(db, 'portal_groups').includes('role')) return;
        db.exec("ALTER TABLE portal_groups ADD COLUMN role TEXT NOT NULL DEFAULT 'operator' CHECK(role IN ('admin', 'operator'))");
        if (db.prepare("SELECT 1 FROM users WHERE role = 'operator' LIMIT 1").get()) migrateOperatorAccess(db);

        // Copy both sides of the foreign key before dropping the old tables so existing memberships survive.
        db.exec(`
            CREATE TABLE users_with_group_roles (
                username TEXT PRIMARY KEY, salt BLOB NOT NULL, password_hash BLOB NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'operator')),
                enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
                totp_secret BLOB, totp_last_step INTEGER,
                access_tags TEXT NOT NULL DEFAULT '[]' CHECK(json_type(access_tags) = 'array')
            );
            INSERT INTO users_with_group_roles (username, salt, password_hash, role, enabled, totp_secret, totp_last_step, access_tags)
                SELECT username, salt, password_hash, CASE role WHEN 'viewer' THEN 'operator' ELSE role END,
                    enabled, totp_secret, totp_last_step, access_tags FROM users;
            CREATE TABLE memberships_with_group_roles (
                group_name TEXT NOT NULL REFERENCES portal_groups(name) ON UPDATE CASCADE ON DELETE CASCADE,
                username TEXT NOT NULL REFERENCES users_with_group_roles(username) ON DELETE CASCADE,
                PRIMARY KEY (group_name, username)
            );
            INSERT INTO memberships_with_group_roles (group_name, username)
                SELECT group_name, username FROM group_memberships;
            DROP TABLE group_memberships;
            DROP TABLE users;
            ALTER TABLE users_with_group_roles RENAME TO users;
            ALTER TABLE memberships_with_group_roles RENAME TO group_memberships;
            CREATE INDEX group_memberships_user ON group_memberships(username, group_name);
        `);
    },
    // 8: keep the original enrollment tags separate from editable gateway access tags.
    db => {
        if (!columns(db, 'gateways').includes('enrollment_tags')) {
            db.exec(`ALTER TABLE gateways ADD COLUMN enrollment_tags TEXT
                CHECK(enrollment_tags IS NULL OR json_type(enrollment_tags) = 'array')`);
        }
    }
];

function migrateOperatorAccess(db) {
    const used = new Set(db.prepare(`
        SELECT name AS value FROM portal_groups
        UNION SELECT tag.value FROM portal_groups, json_each(portal_groups.access_tags) AS tag
        UNION SELECT tag.value FROM users, json_each(users.access_tags) AS tag
        UNION SELECT tag.value FROM gateways, json_each(gateways.access_tags) AS tag
        UNION SELECT tag.value FROM enrollment_profiles, json_each(enrollment_profiles.access_tags) AS tag
        UNION SELECT tag.value FROM automatic_enrollment, json_each(automatic_enrollment.access_tags) AS tag
    `).all().map(row => row.value));
    const base = 'legacy-operator-access';
    let tag = base;
    for (let suffix = 2; used.has(tag); suffix++) tag = base + '-' + suffix;

    db.prepare('INSERT INTO portal_groups (name, access_tags) VALUES (?, json_array(?))').run(tag, tag);
    db.prepare("INSERT INTO group_memberships (group_name, username) SELECT ?, username FROM users WHERE role = 'operator'").run(tag);
    db.prepare("UPDATE gateways SET access_tags = json_insert(access_tags, '$[#]', ?)").run(tag);
}

function columns(db, table) {
    return db.prepare('PRAGMA table_info(' + table + ')').all().map(column => column.name);
}

function writeTransaction(db, operation) {
    db.exec('BEGIN IMMEDIATE');
    try {
        const result = operation();
        db.exec('COMMIT');
        return result;
    } catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
}

function migrate(db) {
    const current = db.prepare('PRAGMA user_version').get().user_version;
    if (current > migrations.length) {
        throw new Error('The portal database was created by a newer version. Upgrade the portal before starting it.');
    }
    for (let version = current; version < migrations.length; version++) {
        writeTransaction(db, () => {
            migrations[version](db);
            db.exec('PRAGMA user_version = ' + (version + 1));
        });
    }
}

function normalizeUsername(value) {
    const username = typeof value === 'string' ? value.trim().toLowerCase() : '';
    return usernamePattern.test(username) ? username : '';
}

function validPassword(password) {
    return typeof password === 'string' && password.length >= 12 && Buffer.byteLength(password) <= 1024;
}

async function passwordRecord(password) {
    if (!validPassword(password)) throw new Error('Use a password of at least 12 characters and at most 1024 UTF-8 bytes.');
    const salt = randomBytes(16);
    return { salt, hash: await derive(password, salt, 32, kdfOptions) };
}

async function verifyPassword(password, record) {
    const salt = record ? Buffer.from(record.salt) : Buffer.alloc(16);
    const expected = record ? Buffer.from(record.password_hash) : Buffer.alloc(32);
    const supplied = typeof password === 'string' && Buffer.byteLength(password) <= 1024 ? password : '';
    const actual = await derive(supplied, salt, 32, kdfOptions);
    return timingSafeEqual(actual, expected) && Boolean(record?.enabled);
}

async function loadOrCreateKey(directory) {
    const file = path.join(directory, 'enrollment.key');
    try {
        return loadKey(directory);
    } catch (error) {
        if (error.code !== 'ENOENT') throw error;
    }
    const key = randomBytes(32);
    await writePrivateFile(file, key);
    return key;
}

function loadKey(directory) {
    const file = path.join(directory, 'enrollment.key');
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || (process.platform !== 'win32' && (stat.mode & 0o077))) {
        throw new Error('Restrict the enrollment key to a private regular file (mode 0600).');
    }
    const key = fs.readFileSync(file);
    if (key.length !== 32) throw new Error('Invalid enrollment encryption key.');
    return key;
}

function encryptSecret(key, secret) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), encrypted]);
}

function decryptSecret(key, encoded) {
    const data = Buffer.from(encoded);
    if (data.length < 28) throw new Error('Invalid encrypted relay credential.');
    const decipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12));
    decipher.setAuthTag(data.subarray(12, 28));
    return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString('utf8');
}

module.exports = {
    dataDirectory, openDatabase, writeTransaction, normalizeUsername, validPassword, passwordRecord, verifyPassword,
    loadOrCreateKey, loadKey, encryptSecret, decryptSecret
};
