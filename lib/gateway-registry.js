'use strict';

const fs = require('node:fs');
const { isIP } = require('node:net');
const { normalizeAccessTags, readAccessTags } = require('./access-tags');

const fields = {
    id: 'id', name: 'name', label: 'label', webHost: 'web_host', webPort: 'web_port',
    browserPort: 'browser_port', webTunnelPort: 'web_tunnel_port', sshTunnelPort: 'ssh_tunnel_port',
    sshFingerprint: 'ssh_fingerprint', addressTokenHash: 'address_token_hash',
    tunnelPublicKey: 'tunnel_public_key', reportRelayPort: 'report_relay_port',
    hostname: 'hostname', publicIpv4: 'public_ipv4', publicIpv6: 'public_ipv6',
    publicIpv4ObservedAt: 'public_ipv4_observed_at', publicIpv6ObservedAt: 'public_ipv6_observed_at',
    webHttpsPort: 'web_https_port', webCertificateFingerprint: 'web_certificate_fingerprint',
    webCaFile: 'web_ca_file', webTrustedCertificate: 'web_trusted_certificate',
    webTrustedHost: 'web_trusted_host', webCertificateTrust: 'web_certificate_trust',
    relayBinding: 'relay_binding', enrollmentPending: 'enrollment_pending', accessPending: 'access_pending',
    revoked: 'revoked', relayKeyRemovalPending: 'relay_key_removal_pending',
    revokedTokenHash: 'revoked_token_hash', resetTokenHash: 'reset_token_hash', accessTags: 'access_tags',
    enrollmentTags: 'enrollment_tags'
};
const booleanFields = new Set(['enrollmentPending', 'accessPending', 'revoked', 'relayKeyRemovalPending']);
const nullableFields = new Set(['publicIpv4', 'publicIpv6', 'webCertificateFingerprint', 'enrollmentTags']);
const portFields = ['browserPort', 'webTunnelPort', 'sshTunnelPort'];

function decode(row) {
    if (!row) return;
    const record = {};
    for (const [field, column] of Object.entries(fields)) {
        const value = row[column];
        if ((field === 'publicIpv4' || field === 'publicIpv6') && !row[column + '_reported']) continue;
        if (value === null && !nullableFields.has(field)) continue;
        if (field === 'accessTags') {
            const tags = readAccessTags(value);
            if (tags.length) record[field] = tags;
        } else if (field === 'enrollmentTags') {
            record[field] = value === null ? null : readAccessTags(value);
        } else {
            record[field] = field === 'relayBinding' ? JSON.parse(value) : booleanFields.has(field) ? Boolean(value) : value;
        }
    }
    return record;
}

function canonicalIpv6(value) {
    const address = value.replace(/^\[|\]$/g, '');
    return isIP(address) === 6 && !address.includes('%')
        ? new URL('http://[' + address + ']/').hostname.slice(1, -1) : '';
}

function searchTerms(gateway, interfaceIp) {
    const values = [gateway.id, gateway.label || gateway.name, gateway.hostname, gateway.webHost,
        gateway.webTrustedHost, gateway.publicIpv4, gateway.publicIpv6, interfaceIp]
        .filter(value => typeof value === 'string');
    for (const address of [gateway.publicIpv6, interfaceIp]) {
        if (typeof address === 'string') {
            const canonical = canonicalIpv6(address);
            if (canonical) values.push(canonical);
        }
    }
    return values.join(' ').toLowerCase();
}

function tagsMatch(term, accessTags, enrollmentTags) {
    return Number([accessTags, enrollmentTags].some(tags => readAccessTags(tags)
        .some(tag => typeof tag === 'string' && tag.toLowerCase().includes(term))));
}

class GatewayRegistry {
    constructor(db) {
        this.db = db;
        db.function('gateway_tags_match', { deterministic: true }, tagsMatch);
        const columns = [...Object.values(fields), 'search_terms', 'public_ipv4_reported', 'public_ipv6_reported'];
        this.insert = db.prepare(`INSERT INTO gateways (${columns.join(', ')})
            VALUES (${columns.map(() => '?').join(', ')})`);
        this.update = db.prepare(`UPDATE gateways SET ${columns.slice(1).map(column => column + ' = ?').join(', ')} WHERE id = ?`);
        this.lookup = db.prepare('SELECT * FROM gateways WHERE id = ?');
        this.addressLookup = db.prepare('SELECT ip FROM gateway_addresses WHERE gateway_id = ?');
        this.claimPort = db.prepare('INSERT INTO gateway_ports (port, gateway_id) VALUES (?, ?)');
        this.releasePorts = db.prepare('DELETE FROM gateway_ports WHERE gateway_id = ?');
    }

    transaction(operation) {
        this.db.exec('BEGIN IMMEDIATE');
        try {
            const result = operation();
            this.db.exec('COMMIT');
            return result;
        } catch (error) {
            this.db.exec('ROLLBACK');
            throw error;
        }
    }

    initialized() {
        return Boolean(this.db.prepare("SELECT 1 FROM registry_migrations WHERE name = 'legacy-json'").get());
    }

    initialize(file, validate, required = false) {
        return this.transaction(() => {
            if (this.initialized()) return { imported: false, count: 0 };
            const exists = fs.existsSync(file);
            if (!exists && required) throw new Error('The configured GATEWAYS_FILE does not exist.');
            const records = exists ? JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')) : [];
            if (!Array.isArray(records)) throw new Error('The legacy gateway registry must be an array.');
            for (const record of records) {
                if (!record || typeof record !== 'object' || Array.isArray(record)) throw new Error('Invalid legacy gateway record.');
                if (Object.keys(record).some(field => !Object.hasOwn(fields, field))) {
                    throw new Error('The legacy gateway registry contains an unsupported field; migration was not performed.');
                }
                validate(record);
                this.write(record, true);
            }
            const addressFile = file + '.addresses.json';
            if (fs.existsSync(addressFile)) {
                const addresses = JSON.parse(fs.readFileSync(addressFile, 'utf8').replace(/^\uFEFF/, ''));
                if (!addresses || typeof addresses !== 'object' || Array.isArray(addresses)) {
                    throw new Error('Invalid legacy gateway addresses.');
                }
                for (const record of records) {
                    const address = Object.hasOwn(addresses, record.id) && addresses[record.id];
                    if (!record.addressTokenHash || !address) continue;
                    if (typeof address.ip !== 'string' || address.ip.includes('%') || !isIP(address.ip)) {
                        throw new Error('Invalid legacy gateway address.');
                    }
                    this.writeAddress(record, address.ip);
                }
            }
            this.db.prepare("INSERT INTO registry_migrations (name) VALUES ('legacy-json')").run();
            return { imported: exists, count: records.length };
        });
    }

    all() {
        return this.db.prepare('SELECT * FROM gateways ORDER BY id').all().map(decode);
    }

    get(id) {
        return decode(this.lookup.get(id));
    }

    write(record, insert) {
        const existing = insert ? undefined : this.get(record.id);
        if (!insert && !existing) throw new Error('Gateway no longer exists.');
        const values = Object.keys(fields).map(field => {
            const value = record[field];
            if (field === 'accessTags') {
                return JSON.stringify(normalizeAccessTags(value === undefined ? existing?.accessTags : value));
            }
            if (field === 'enrollmentTags') {
                const tags = existing?.enrollmentTags ?? value;
                return tags == null ? null : JSON.stringify(normalizeAccessTags(tags));
            }
            if (value === undefined || value === null) return null;
            return field === 'relayBinding' ? JSON.stringify(value) : booleanFields.has(field) ? Number(value) : value;
        });
        const terms = searchTerms(record, this.addressLookup.get(record.id)?.ip);
        const reported = ['publicIpv4', 'publicIpv6'].map(field => Number(Object.hasOwn(record, field) && record[field] !== undefined));
        if (insert) this.insert.run(...values, terms, ...reported);
        else this.update.run(...values.slice(1), terms, ...reported, record.id);
        if (!existing || portFields.some(field => existing[field] !== record[field])) {
            this.releasePorts.run(record.id);
            for (const field of portFields) this.claimPort.run(record[field], record.id);
        }
    }

    add(record) {
        this.transaction(() => this.write(record, true));
    }

    replace(record) {
        this.transaction(() => this.write(record, false));
    }

    remove(id) {
        const result = this.db.prepare('DELETE FROM gateways WHERE id = ?').run(id);
        if (!result.changes) throw new Error('Gateway no longer exists.');
    }

    addresses() {
        return this.db.prepare('SELECT gateway_id, ip FROM gateway_addresses').all();
    }

    writeAddress(gateway, ip) {
        this.db.prepare(`INSERT INTO gateway_addresses (gateway_id, ip) VALUES (?, ?)
            ON CONFLICT(gateway_id) DO UPDATE SET ip = excluded.ip`).run(gateway.id, ip);
        this.db.prepare('UPDATE gateways SET search_terms = ? WHERE id = ?').run(searchTerms(gateway, ip), gateway.id);
    }

    saveAddress(gateway, ip) {
        this.transaction(() => this.writeAddress(gateway, ip));
    }

    search(query, requestedPage = 1, accessTags) {
        const term = query.trim().toLowerCase();
        const canonical = canonicalIpv6(term);
        const tagFilter = accessTags === undefined ? '' : ` AND EXISTS (
            SELECT 1 FROM json_each(gateways.access_tags) AS gateway_tag
            JOIN json_each(?) AS viewer_tag ON gateway_tag.value = viewer_tag.value)`;
        const where = `WHERE (COALESCE(revoked, 0) = 0 OR relay_key_removal_pending = 1)
            AND (? = '' OR instr(search_terms, ?) > 0 OR (? != '' AND instr(search_terms, ?) > 0)
                OR gateway_tags_match(?, access_tags, enrollment_tags))` + tagFilter;
        const parameters = [term, term, canonical, canonical, term];
        if (accessTags !== undefined) parameters.push(JSON.stringify(accessTags));
        const total = this.db.prepare('SELECT COUNT(*) AS count FROM gateways ' + where).get(...parameters).count;
        const pageCount = Math.max(1, Math.ceil(total / 50));
        const page = Math.min(pageCount, Math.max(1, Number.isSafeInteger(requestedPage) ? requestedPage : 1));
        const rows = this.db.prepare('SELECT id FROM gateways ' + where + ' ORDER BY id LIMIT 50 OFFSET ?')
            .all(...parameters, (page - 1) * 50);
        return { ids: rows.map(row => row.id), total, page, pageCount };
    }
}

module.exports = { GatewayRegistry };
