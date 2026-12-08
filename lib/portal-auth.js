'use strict';

const { randomBytes, timingSafeEqual, createHash } = require('node:crypto');
const { writeTransaction, normalizeUsername, validPassword, passwordRecord, verifyPassword, loadOrCreateKey, encryptSecret, decryptSecret } =
    require('./portal-database');
const totp = require('./totp');
const { normalizeAccessTags, readAccessTags } = require('./access-tags');

const userRoles = ['admin', 'operator'];
const effectiveRole = `CASE WHEN users.role = 'admin' OR EXISTS (
    SELECT 1 FROM group_memberships AS membership
    JOIN portal_groups AS groups ON groups.name = membership.group_name
    WHERE membership.username = users.username AND groups.role = 'admin'
) THEN 'admin' ELSE 'operator' END`;

const failureWindow = 300000;
const userFailureLimit = 10;
// Per-source limit stops one client from spraying a common password across many usernames.
const sourceFailureLimit = 30;

function readUser(row) {
    if (row) {
        const { access_tags, ...user } = row;
        return { ...user, accessTags: readAccessTags(access_tags) };
    }
}

class PortalAuth {
    constructor(db, directory) {
        this.db = db;
        this.directory = directory;
        this.active = 0;
        this.waiting = [];
        this.failures = new Map();
        this.sourceFailures = new Map();
        this.setupFailures = null;
        this.setupToken = this.hasUsers() ? null : randomBytes(32).toString('hex');
        this.accessByUsername = db.prepare(`SELECT username, ${effectiveRole} AS role, enabled, access_tags
            FROM users WHERE username = ?`);
    }

    hasUsers() {
        return Boolean(this.db.prepare('SELECT 1 FROM users LIMIT 1').get());
    }

    async work(operation) {
        if (this.active >= 4) {
            if (this.waiting.length >= 128) return null;
            await new Promise(resolve => this.waiting.push(resolve));
        } else this.active++;
        try {
            return await operation();
        } finally {
            const next = this.waiting.shift();
            if (next) next();
            else this.active--;
        }
    }

    getUser(username) {
        return readUser(this.db.prepare(`SELECT username, role, ${effectiveRole} AS effectiveRole, enabled,
            salt, password_hash, access_tags FROM users WHERE username = ?`).get(normalizeUsername(username)));
    }

    getAccess(username) {
        return readUser(this.accessByUsername.get(normalizeUsername(username)));
    }

    listUsers() {
        return this.db.prepare(`SELECT username, role, ${effectiveRole} AS effectiveRole, enabled,
            totp_secret IS NOT NULL AS mfa, access_tags FROM users ORDER BY username`).all().map(readUser);
    }

    static limited(map, key, limit) {
        const entry = map.get(key);
        if (!entry || entry.until <= Date.now()) {
            map.delete(key);
            return false;
        }
        return entry.count >= limit;
    }

    static count(map, key) {
        const entry = map.get(key);
        if (!entry || entry.until <= Date.now()) {
            if (map.size >= 10000) map.delete(map.keys().next().value);
            map.set(key, { count: 1, until: Date.now() + failureWindow });
        } else entry.count++;
    }

    blocked(username, source) {
        return PortalAuth.limited(this.failures, normalizeUsername(username) || '<invalid>', userFailureLimit) ||
            Boolean(source && PortalAuth.limited(this.sourceFailures, source, sourceFailureLimit));
    }

    failure(username, source) {
        PortalAuth.count(this.failures, normalizeUsername(username) || '<invalid>');
        if (source) PortalAuth.count(this.sourceFailures, source);
    }

    async authenticate(username, password, source) {
        if (this.blocked(username, source)) return { status: 429 };
        const user = this.getUser(username);
        const result = await this.work(() => verifyPassword(password, user));
        if (result === null) return { status: 503 };
        if (!result) {
            this.failure(username, source);
            return { status: 401 };
        }
        const current = this.getUser(username);
        if (!current?.enabled || !Buffer.from(current.salt).equals(Buffer.from(user.salt)) ||
            !Buffer.from(current.password_hash).equals(Buffer.from(user.password_hash))) return { status: 401 };
        this.failures.delete(user.username);
        return {
            status: 200, user: { username: current.username, role: current.effectiveRole, accessTags: current.accessTags },
            mfa: this.mfaEnabled(current.username)
        };
    }

    mfaEnabled(username) {
        return Boolean(this.db.prepare('SELECT totp_secret IS NOT NULL AS mfa FROM users WHERE username = ?')
            .get(normalizeUsername(username))?.mfa);
    }

    async key() {
        this.encryptionKey ||= await loadOrCreateKey(this.directory);
        return this.encryptionKey;
    }

    // Second sign-in step. Counts failures toward the same user and source limits as passwords.
    async verifyMfa(username, code, source, authorized = () => true) {
        username = normalizeUsername(username);
        if (this.blocked(username, source)) return { status: 429 };
        const row = this.db.prepare('SELECT totp_secret, totp_last_step, enabled FROM users WHERE username = ?').get(username);
        if (!row?.enabled || !row.totp_secret) return { status: 401 };
        const secret = Buffer.from(decryptSecret(await this.key(), row.totp_secret), 'base64');
        if (!authorized()) return { status: 401 };
        const step = totp.verify(secret, code, row.totp_last_step);
        // The conditional update makes each code single-use and checks that MFA is still enabled.
        const current = step === null ? undefined : this.db.prepare(`UPDATE users SET totp_last_step = ?
            WHERE username = ? AND enabled = 1 AND totp_secret = ? AND totp_last_step IS ?
            RETURNING ${effectiveRole} AS role, access_tags`).get(step, username, row.totp_secret, row.totp_last_step);
        if (!current) {
            this.failure(username, source);
            return { status: 401 };
        }
        this.failures.delete(username);
        return { status: 200, user: { username, role: current.role, accessTags: readAccessTags(current.access_tags) } };
    }

    async enableMfa(username, secret, code) {
        username = normalizeUsername(username);
        const step = totp.verify(secret, code, null);
        if (step === null) return { status: 400, error: 'The code did not match. Check the time on your device and try again.' };
        const encrypted = encryptSecret(await this.key(), secret.toString('base64'));
        const updated = this.db.prepare('UPDATE users SET totp_secret = ?, totp_last_step = ? WHERE username = ? AND totp_secret IS NULL')
            .run(encrypted, step, username);
        if (!updated.changes) return { status: 409, error: 'Two-step verification is already enabled.' };
        return { status: 204, username };
    }

    disableMfa(username) {
        username = normalizeUsername(username);
        const updated = this.db.prepare('UPDATE users SET totp_secret = NULL, totp_last_step = NULL WHERE username = ?').run(username);
        return updated.changes ? { status: 204, username } : { status: 404, error: 'User not found.' };
    }

    async setup(token, password, confirmation) {
        if (!this.setupToken || this.hasUsers()) return { status: 409, error: 'Initial setup is already complete.' };
        if (this.setupFailures?.until > Date.now() && this.setupFailures.count >= 10) {
            return { status: 429, error: 'Too many setup attempts. Try again later.' };
        }
        const equal = timingSafeEqual(createHash('sha256').update(String(token || '')).digest(),
            createHash('sha256').update(this.setupToken).digest());
        if (!equal) {
            if (!this.setupFailures || this.setupFailures.until <= Date.now()) {
                this.setupFailures = { count: 1, until: Date.now() + 300000 };
            } else this.setupFailures.count++;
            return { status: 401, error: 'Invalid setup token.' };
        }
        if (password !== confirmation || !validPassword(password)) {
            return { status: 400, error: 'Passwords must match and contain at least 12 characters.' };
        }
        const record = await this.work(() => passwordRecord(password));
        if (!record) return { status: 503, error: 'Too many authentication requests. Try again.' };
        const result = this.db.prepare(`INSERT INTO users (username, salt, password_hash, role)
            SELECT 'admin', ?, ?, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users)`).run(record.salt, record.hash);
        if (!result.changes) return { status: 409, error: 'Initial setup is already complete.' };
        this.setupToken = null;
        return { status: 201 };
    }

    async createUser(username, password, role, authorized = () => true, accessTags) {
        username = normalizeUsername(username);
        if (!username || !validPassword(password) || !userRoles.includes(role)) {
            return { status: 400, error: 'Use a valid username, password and role.' };
        }
        const tags = JSON.stringify(normalizeAccessTags(accessTags));
        if (this.getUser(username)) return { status: 409, error: 'That user already exists.' };
        const record = await this.work(() => passwordRecord(password));
        if (!record) return { status: 503, error: 'Too many authentication requests. Try again.' };
        if (!authorized()) return { status: 403, error: 'Your session has ended.' };
        if (this.getUser(username)) return { status: 409, error: 'That user already exists.' };
        this.db.prepare('INSERT INTO users (username, salt, password_hash, role, access_tags) VALUES (?, ?, ?, ?, ?)')
            .run(username, record.salt, record.hash, role, tags);
        return { status: 201, username };
    }

    async resetPassword(username, password, authorized = () => true) {
        username = normalizeUsername(username);
        if (!username || !this.getUser(username)) return { status: 404, error: 'User not found.' };
        if (!validPassword(password)) return { status: 400, error: 'Use a password of at least 12 characters.' };
        const record = await this.work(() => passwordRecord(password));
        if (!record) return { status: 503, error: 'Too many authentication requests. Try again.' };
        if (!authorized()) return { status: 403, error: 'Your session has ended.' };
        const updated = this.db.prepare('UPDATE users SET salt = ?, password_hash = ? WHERE username = ?')
            .run(record.salt, record.hash, username);
        if (!updated.changes) return { status: 404, error: 'User not found.' };
        return { status: 204, username };
    }

    changeUser(username, actor, action, role, accessTags) {
        if (action === 'delete') return this.mutateUser(username, actor, {}, true);
        if (action === 'disable' || action === 'enable') return this.updateUser(username, actor, { enabled: action === 'enable' });
        if (action === 'role') return this.updateUser(username, actor, { role });
        if (action === 'access-tags') return this.updateUser(username, actor, { accessTags });
        return { status: 400, error: 'Invalid user action.' };
    }

    updateUser(username, actor, { role, enabled, accessTags }) {
        if ((role !== undefined && !userRoles.includes(role)) ||
            (enabled !== undefined && typeof enabled !== 'boolean') ||
            (role === undefined && enabled === undefined && accessTags === undefined)) {
            return { status: 400, error: 'Provide a valid role, enabled flag or access tags.' };
        }
        const tags = accessTags === undefined ? null : JSON.stringify(normalizeAccessTags(accessTags));
        return this.mutateUser(username, actor, { role, enabled, tags });
    }

    mutateUser(username, actor, { role, enabled, tags }, remove = false) {
        username = normalizeUsername(username);
        return writeTransaction(this.db, () => {
            const user = this.db.prepare('SELECT role, enabled FROM users WHERE username = ?').get(username);
            if (!user) return { status: 404, error: 'User not found.' };
            const revokesAdminAccess = remove || enabled === false || (user.role === 'admin' && role === 'operator');
            if (username === actor && revokesAdminAccess) {
                return { status: 409, error: 'You cannot disable, delete or demote your own account.' };
            }
            if (user.enabled && user.role === 'admin' && revokesAdminAccess &&
                !this.db.prepare("SELECT 1 FROM users WHERE username <> ? AND enabled = 1 AND role = 'admin' LIMIT 1").get(username)) {
                return { status: 409, error: 'At least one enabled direct administrator is required.' };
            }
            if (remove) {
                this.db.prepare('DELETE FROM users WHERE username = ?').run(username);
            } else {
                this.db.prepare(`UPDATE users SET role = COALESCE(?, role), enabled = COALESCE(?, enabled),
                    access_tags = COALESCE(?, access_tags) WHERE username = ?`)
                    .run(role ?? null, enabled === undefined ? null : Number(enabled), tags, username);
            }
            return { status: 204, username };
        });
    }
}

module.exports = { PortalAuth, userRoles };
