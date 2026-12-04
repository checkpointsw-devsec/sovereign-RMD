'use strict';

// Persistent audit trail of security-relevant actions: sign-ins, user and enrollment changes, gateway access.
// Events also go to stdout as JSON lines so an existing log collector or SIEM can ingest them.
const eventPattern = /^[a-z0-9_]{1,64}$/;
const textField = value => typeof value === 'string' && value ? value.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 200) : null;
const retentionDays = 400;

class AuditLog {
    constructor(db) {
        this.db = db;
        this.insert = db.prepare('INSERT INTO audit_log (at, actor, event, gateway_id, detail, source) VALUES (?, ?, ?, ?, ?, ?)');
        this.failed = false;
        // Called with every recorded event, for example to forward it as an alert.
        this.listeners = [];
    }

    record(event, { actor, gatewayId, detail, source } = {}) {
        if (!eventPattern.test(event)) throw new Error('Invalid audit event name.');
        const at = Date.now();
        const entry = { actor: textField(actor), gatewayId: textField(gatewayId), detail: textField(detail), source: textField(source) };
        console.log(JSON.stringify({
            timestamp: new Date(at).toISOString(), level: 'info', event,
            ...Object.fromEntries(Object.entries({ username: entry.actor, gatewayId: entry.gatewayId, detail: entry.detail,
                source: entry.source }).filter(([, value]) => value))
        }));
        try {
            this.insert.run(at, entry.actor, event, entry.gatewayId, entry.detail, entry.source);
            this.failed = false;
        } catch {
            // Never fail the user action because the audit table is busy; stdout above still carries the event.
            if (!this.failed) process.stderr.write(JSON.stringify({ level: 'error', operation: 'audit_write' }) + '\n');
            this.failed = true;
        }
        for (const listener of this.listeners) {
            try {
                listener({ event, at, ...entry });
            } catch {
                // Forwarding is best effort and must never fail the recorded action.
            }
        }
    }

    page({ page = 0, actor, gatewayId, event } = {}, size = 100) {
        const filters = [];
        const values = [];
        if (actor) { filters.push('actor = ?'); values.push(actor); }
        if (gatewayId) { filters.push('gateway_id = ?'); values.push(gatewayId); }
        if (event) { filters.push("event LIKE ? ESCAPE '\\'"); values.push(event.replace(/[%_\\]/g, '\\$&') + '%'); }
        const where = filters.length ? ' WHERE ' + filters.join(' AND ') : '';
        const rows = this.db.prepare('SELECT * FROM audit_log' + where + ' ORDER BY id DESC LIMIT ? OFFSET ?')
            .all(...values, size + 1, page * size);
        return { rows: rows.slice(0, size), more: rows.length > size };
    }

    prune(now = Date.now()) {
        this.db.prepare('DELETE FROM audit_log WHERE at < ?').run(now - retentionDays * 86400000);
    }
}

module.exports = { AuditLog, retentionDays };
