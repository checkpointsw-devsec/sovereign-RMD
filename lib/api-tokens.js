'use strict';

// Named, scoped provisioning API tokens. Only a SHA-256 digest is stored; the token is shown once at creation.
const { createHash, randomBytes, randomUUID, timingSafeEqual } = require('node:crypto');

// Provisioning scopes, then management scopes that mirror the administrator pages.
const scopes = ['register', 'unregister', 'status', 'gateways', 'profiles', 'enrollment', 'bundles', 'alerts', 'audit', 'tokens', 'users', 'groups'];
const namePattern = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
const tokenPattern = /^gwa_([0-9a-f]{64})$/;
const digest = value => createHash('sha256').update(value).digest('hex');

class ApiTokens {
    constructor(db) {
        this.db = db;
    }

    list() {
        return this.db.prepare('SELECT id, name, scopes, created_at, created_by, expires_at, last_used_at FROM api_tokens ORDER BY created_at DESC').all()
            .map(row => ({ ...row, scopes: row.scopes.split(',') }));
    }

    create(name, requested, createdBy, days) {
        name = typeof name === 'string' ? name.trim() : '';
        const chosen = scopes.filter(scope => requested.includes(scope));
        if (!namePattern.test(name) || !chosen.length || chosen.length !== requested.length ||
            !(days === null || (Number.isInteger(days) && days >= 1 && days <= 365))) {
            return { status: 400, error: 'Enter a name (letters, digits, space, dot, dash), choose at least one scope and a validity period.' };
        }
        if (this.db.prepare('SELECT 1 FROM api_tokens WHERE name = ?').get(name)) {
            return { status: 409, error: 'A token with that name already exists.' };
        }
        const secret = 'gwa_' + randomBytes(32).toString('hex');
        const now = Date.now();
        this.db.prepare(`INSERT INTO api_tokens (id, name, token_hash, scopes, created_at, created_by, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)`).run(randomUUID(), name, digest(secret), chosen.join(','), now, createdBy,
            days === null ? null : now + days * 86400000);
        return { status: 201, secret, name };
    }

    revoke(id) {
        const row = this.db.prepare('SELECT name FROM api_tokens WHERE id = ?').get(String(id || ''));
        if (!row) return { status: 404, error: 'Token not found.' };
        this.db.prepare('DELETE FROM api_tokens WHERE id = ?').run(id);
        return { status: 204, name: row.name };
    }

    // Returns { id, name, scopes, expiresAt } when the bearer value is a current token with the scope, otherwise undefined.
    authorizeToken(header, scope) {
        const secret = /^Bearer (\S+)$/.exec(header || '')?.[1];
        if (!secret || !tokenPattern.test(secret)) return;
        const hash = digest(secret);
        const row = this.db.prepare('SELECT id, name, token_hash, scopes, expires_at FROM api_tokens WHERE token_hash = ?').get(hash);
        if (!row || !timingSafeEqual(Buffer.from(row.token_hash, 'hex'), Buffer.from(hash, 'hex')) ||
            !row.scopes.split(',').includes(scope) || (row.expires_at && row.expires_at <= Date.now())) return;
        this.db.prepare('UPDATE api_tokens SET last_used_at = ? WHERE id = ?').run(Date.now(), row.id);
        return { id: row.id, name: row.name, scopes: row.scopes.split(','), expiresAt: row.expires_at };
    }

    // Returns the token name when the bearer value is a current token with the scope, otherwise undefined.
    authorize(header, scope) {
        return this.authorizeToken(header, scope)?.name;
    }
}

module.exports = { ApiTokens, scopes };
