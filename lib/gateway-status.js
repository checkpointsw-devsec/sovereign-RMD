'use strict';

const fs = require('node:fs');

// Ports with a listening TCP socket in this network namespace. The relay's sshd opens each gateway's tunnel ports
// on the host's loopback; the portal shares the host network, so /proc/net shows them without connecting through
// the tunnel (a connection would reach the gateway's own SSH or HTTPS service). undefined when /proc is unavailable.
function listeningPorts(files = ['/proc/net/tcp', '/proc/net/tcp6']) {
    const ports = new Set();
    let readable = false;
    for (const file of files) {
        let text;
        try {
            text = fs.readFileSync(file, 'utf8');
            readable = true;
        } catch {
            continue;
        }
        for (const line of text.split('\n').slice(1)) {
            const fields = line.trim().split(/\s+/);
            // Field 4 is the socket state; 0A is LISTEN. Field 2 is the local address:port in hex.
            if (fields.length > 3 && fields[3] === '0A') ports.add(parseInt(fields[1].split(':').pop(), 16));
        }
    }
    return readable ? ports : undefined;
}

// Per-gateway operational status: last lease, tunnel state and the outcome of the latest enrollment. Lease times
// and tunnel states are kept in memory and written in batches by flush(); enrollment outcomes immediately.
class GatewayStatus {
    constructor(db) {
        this.db = db;
        this.rows = new Map(db.prepare('SELECT * FROM gateway_status').all().map(row => [row.id, row]));
        this.dirty = new Set();
        this.upsert = db.prepare(`INSERT INTO gateway_status
            (id, last_lease_at, tunnel_up, tunnel_since, down_alerted, enrollment_event, enrollment_at, enrollment_error)
            VALUES (@id, @last_lease_at, @tunnel_up, @tunnel_since, @down_alerted, @enrollment_event, @enrollment_at, @enrollment_error)
            ON CONFLICT(id) DO UPDATE SET last_lease_at = excluded.last_lease_at, tunnel_up = excluded.tunnel_up,
            tunnel_since = excluded.tunnel_since, down_alerted = excluded.down_alerted,
            enrollment_event = excluded.enrollment_event, enrollment_at = excluded.enrollment_at,
            enrollment_error = excluded.enrollment_error`);
    }

    get(id) {
        return this.rows.get(id) || {};
    }

    row(id) {
        if (!this.rows.has(id)) {
            this.rows.set(id, { id, last_lease_at: null, tunnel_up: null, tunnel_since: null, down_alerted: 0,
                enrollment_event: null, enrollment_at: null, enrollment_error: null });
        }
        return this.rows.get(id);
    }

    write(row) {
        try {
            this.upsert.run(row);
            this.dirty.delete(row.id);
        } catch {
            // Status is advisory; a busy database must not fail the lease or enrollment. flush() retries.
            this.dirty.add(row.id);
        }
    }

    lease(id, at = Date.now()) {
        this.row(id).last_lease_at = at;
        this.dirty.add(id);
    }

    enrollment(id, event, error, at = Date.now()) {
        const row = this.row(id);
        Object.assign(row, { enrollment_event: event, enrollment_at: at, enrollment_error: error ? String(error).slice(0, 200) : null });
        this.write(row);
    }

    // Records the observed tunnel state and returns the previous row, so the caller can raise alerts.
    // Changes are written by the next flush(), in one transaction for all gateways.
    tunnel(id, up, at = Date.now()) {
        const row = this.row(id);
        const previous = { ...row };
        if (row.tunnel_up === null || Boolean(row.tunnel_up) !== up) {
            Object.assign(row, { tunnel_up: up ? 1 : 0, tunnel_since: at, down_alerted: 0 });
            this.dirty.add(id);
        }
        return previous;
    }

    alerted(id) {
        this.row(id).down_alerted = 1;
        this.dirty.add(id);
    }

    // Applies one tunnel observation. Returns the alert to raise: 'down' once the tunnel has been down for at least
    // delayMs (0 = never), 'up' when a tunnel that raised 'down' is back, otherwise undefined.
    observe(id, up, delayMs, at = Date.now()) {
        const previous = this.tunnel(id, up, at);
        const changed = previous.tunnel_up === null || Boolean(previous.tunnel_up) !== up;
        if (changed) return up && previous.down_alerted ? { event: 'up', since: previous.tunnel_since } : undefined;
        if (!up && delayMs && !previous.down_alerted && at - previous.tunnel_since >= delayMs) {
            this.alerted(id);
            return { event: 'down', since: previous.tunnel_since };
        }
        return undefined;
    }

    remove(id) {
        for (const key of [...this.rows.keys()]) {
            if (key.toLowerCase() === id.toLowerCase()) {
                this.rows.delete(key);
                this.dirty.delete(key);
            }
        }
    }

    flush() {
        if (!this.dirty.size) return;
        const ids = [...this.dirty];
        try {
            this.db.exec('BEGIN IMMEDIATE');
            for (const id of ids) if (this.rows.has(id)) this.upsert.run(this.rows.get(id));
            this.db.exec('COMMIT');
            for (const id of ids) this.dirty.delete(id);
        } catch {
            try { this.db.exec('ROLLBACK'); } catch { /* no transaction was open */ }
        }
    }
}

module.exports = { GatewayStatus, listeningPorts };
