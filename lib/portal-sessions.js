'use strict';

const { randomBytes } = require('node:crypto');

const newToken = () => randomBytes(32).toString('hex');

class PortalSessions {
    #sessions = new Map();
    #pending = new Map();
    #versions = new Map();

    constructor(idleTimeout, lifetime) {
        this.idleTimeout = idleTimeout;
        this.lifetime = lifetime;
    }

    version(username) {
        return this.#versions.get(username) || 0;
    }

    get(key) {
        return this.#sessions.get(key);
    }

    valid(key, allowSetup = false) {
        const session = this.get(key);
        const now = Date.now();
        return Boolean(session && session.expires > now && session.lastSeen + this.idleTimeout > now &&
            session.authenticationVersion === this.version(session.username) &&
            (allowSetup || !session.mfaSetupRequired));
    }

    start(user, { source, agent, mfaSetupRequired = false }) {
        const key = newToken();
        const now = Date.now();
        this.#sessions.set(key, { ...user, source, agent, mfaSetupRequired,
            authenticationVersion: this.version(user.username), created: now, lastSeen: now, expires: now + this.lifetime });
        return key;
    }

    touch(key) {
        if (this.valid(key, true)) this.get(key).lastSeen = Date.now();
    }

    end(key) {
        this.#sessions.delete(key);
    }

    entries(username) {
        return [...this.#sessions].filter(([key, session]) => session.username === username && this.valid(key, true));
    }

    startPending(username, version) {
        const key = newToken();
        this.#pending.set(key, { username, version, expires: Date.now() + 300000, attempts: 0 });
        return key;
    }

    pending(key) {
        const pending = this.#pending.get(key);
        if (pending?.expires > Date.now() && pending.version === this.version(pending.username)) return pending;
    }

    hasPending(username) {
        for (const [key, pending] of this.#pending) if (pending.username === username && this.pending(key)) return true;
        return false;
    }

    endPending(key) {
        this.#pending.delete(key);
    }

    invalidate(username, keepSession) {
        const version = this.version(username) + 1;
        this.#versions.set(username, version);
        for (const [key, session] of this.#sessions) {
            if (session.username !== username) continue;
            if (key === keepSession) session.authenticationVersion = version;
            else this.end(key);
        }
        for (const [key, pending] of this.#pending) if (pending.username === username) this.endPending(key);
    }

    prune() {
        for (const key of this.#sessions.keys()) if (!this.valid(key, true)) this.end(key);
        for (const key of this.#pending.keys()) if (!this.pending(key)) this.endPending(key);
    }
}

module.exports = { PortalSessions };
