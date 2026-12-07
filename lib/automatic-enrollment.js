'use strict';

const { createHash, timingSafeEqual } = require('node:crypto');
const { isIP } = require('node:net');
const { utils } = require('ssh2');
const { HttpError } = require('./http-safety');

const identityModes = ['public-ipv4', 'interface-ipv4', 'interface-mac'];
const interfacePattern = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$/;
const secretPattern = /^[a-f0-9]{64}$/i;
const hash = value => createHash('sha256').update(value).digest('hex');

function matchesCredential(storedHash, digest) {
    return typeof storedHash === 'string' && secretPattern.test(storedHash) && digest !== undefined &&
        timingSafeEqual(Buffer.from(storedHash, 'hex'), Buffer.from(digest, 'hex'));
}

function validTunnelKey(publicKey) {
    if (typeof publicKey !== 'string' || !/^ssh-ed25519 [A-Za-z0-9+/]{68}$/.test(publicKey)) return false;
    const parsed = utils.parseKey(publicKey);
    return !(parsed instanceof Error) && parsed.type === 'ssh-ed25519' &&
        'ssh-ed25519 ' + parsed.getPublicSSH().toString('base64') === publicKey;
}

function automaticSettings(db) {
    return db.prepare('SELECT * FROM automatic_enrollment WHERE id = 1').get();
}

function saveAutomaticSettings(db, input) {
    if (typeof input.enabled !== 'boolean' || !identityModes.includes(input.identityMode) ||
        (input.allowReenrollment !== undefined && typeof input.allowReenrollment !== 'boolean') ||
        typeof input.interfaceName !== 'string' || !interfacePattern.test(input.interfaceName) ||
        !Number.isInteger(input.portStart) || !Number.isInteger(input.portEnd) ||
        input.portStart < 1024 || input.portEnd > 65535 || input.portEnd - input.portStart < 2 ||
        !Number.isInteger(input.webPort) || input.webPort < 1 || input.webPort > 65535 ||
        typeof input.webHost !== 'string' || input.webHost.length > 253 ||
        !input.webHost.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))) {
        throw new HttpError(400, 'Invalid automatic enrollment identity, interface, HTTPS settings or port range.');
    }
    db.prepare(`UPDATE automatic_enrollment SET enabled = ?, identity_mode = ?, interface_name = ?,
        port_start = ?, port_end = ?, web_host = ?, web_port = ?, allow_reenrollment = ? WHERE id = 1`)
        .run(Number(input.enabled), input.identityMode, input.interfaceName, input.portStart, input.portEnd,
            input.webHost, input.webPort, Number(input.allowReenrollment ?? false));
}

function automaticIdentity(settings, input) {
    if (input.identityMode !== settings.identity_mode || input.interfaceName !== settings.interface_name) {
        throw new HttpError(409, 'Enrollment identity settings changed. Generate and use a new reusable bundle.');
    }
    const value = input.identityValue;
    if (typeof value !== 'string') throw new HttpError(400, 'The selected gateway identity is unavailable.');
    if (settings.identity_mode === 'interface-mac') {
        if (!/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(value) ||
            value === '00:00:00:00:00:00' || (parseInt(value.slice(0, 2), 16) & 1)) {
            throw new HttpError(400, 'Expected a unicast MAC address from the selected interface.');
        }
        return 'gw' + value.replaceAll(':', '').slice(-8).toLowerCase();
    }
    if (isIP(value) !== 4 || /^(?:0|127)\./.test(value) || Number(value.split('.')[0]) >= 224) {
        throw new HttpError(400, 'Expected an IPv4 address from the selected identity source.');
    }
    return 'gw' + value.replaceAll('.', '-');
}

function reserveAutomaticGateway(db, input, excludedPorts, options = {}) {
    if (!validTunnelKey(input.tunnelPublicKey) || typeof input.deviceSecret !== 'string' || !secretPattern.test(input.deviceSecret) ||
        (input.previousDeviceSecret !== undefined &&
            (typeof input.previousDeviceSecret !== 'string' || !secretPattern.test(input.previousDeviceSecret))) ||
        typeof input.sshFingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(input.sshFingerprint)) {
        throw new HttpError(400, 'Expected a dedicated gateway key, fingerprint and device credential.');
    }
    const deviceHash = hash(input.deviceSecret);
    const previousHash = input.previousDeviceSecret === undefined ? undefined : hash(input.previousDeviceSecret);
    db.exec('BEGIN IMMEDIATE');
    try {
        const settings = automaticSettings(db);
        if (!settings.enabled) throw new HttpError(403, 'Automatic enrollment is disabled.');
        if (deviceHash === settings.token_hash) {
            throw new HttpError(400, 'Use a separate credential for this gateway, not the reusable enrollment secret.');
        }
        const credentialOwner = db.prepare('SELECT id FROM enrollment_profiles WHERE token_hash = ?').get(deviceHash)?.id;
        const binding = db.prepare(`SELECT p.* FROM automatic_enrollment_devices d
            JOIN enrollment_profiles p ON p.id = d.gateway_id WHERE d.tunnel_public_key = ?`).get(input.tunnelPublicKey);
        if (binding) {
            const gateway = db.prepare('SELECT revoked, ssh_fingerprint FROM gateways WHERE id = ?').get(binding.id);
            const sameCredential = matchesCredential(binding.token_hash, deviceHash);
            if (!sameCredential && (!gateway?.revoked || !matchesCredential(binding.token_hash, previousHash))) {
                throw new HttpError(409, 'This gateway key is already bound to another device credential.');
            }
            if (gateway?.revoked && !settings.allow_reenrollment) {
                throw new HttpError(410, 'Global re-enrollment is disabled. Enable it in Enrollment settings or use an individual replacement bundle.');
            }
            if (gateway && gateway.ssh_fingerprint !== input.sshFingerprint) {
                throw new HttpError(409, 'The gateway SSH fingerprint changed.');
            }
            if (!sameCredential) {
                if (credentialOwner && credentialOwner !== binding.id) {
                    throw new HttpError(409, 'A different gateway already uses this device credential.');
                }
                db.prepare('UPDATE enrollment_profiles SET token_hash = ? WHERE id = ?').run(deviceHash, binding.id);
                binding.token_hash = deviceHash;
            }
            db.exec('COMMIT');
            return binding;
        }
        if (db.prepare('SELECT 1 FROM gateways WHERE tunnel_public_key = ?').get(input.tunnelPublicKey)) {
            throw new HttpError(409, 'This gateway key already belongs to an existing registration.');
        }
        const base = automaticIdentity(settings, input);
        // Identity and SSH fingerprint select the registration. Its current device credential authorizes recovery.
        const sameDevice = db.prepare(`SELECT g.id, g.revoked, p.token_hash FROM gateways g
            JOIN automatic_enrollment_devices d ON d.gateway_id = g.id
            JOIN enrollment_profiles p ON p.id = g.id
            WHERE g.ssh_fingerprint = ? AND (lower(g.id) = lower(?) OR lower(g.id) LIKE lower(?) ESCAPE '\\')
            ORDER BY lower(p.token_hash) = ? DESC, lower(p.token_hash) = ? DESC LIMIT 1`)
            .get(input.sshFingerprint, base, base.replace(/[%_\\]/g, '\\$&') + '-%', previousHash ?? deviceHash, deviceHash);
        if (sameDevice) {
            if (!matchesCredential(sameDevice.token_hash, deviceHash) &&
                !matchesCredential(sameDevice.token_hash, previousHash)) {
                throw new HttpError(403, 'Gateway recovery requires the existing device credential. Ask an administrator for ' +
                    'an individual replacement bundle if the credential was lost.');
            }
            if (sameDevice.revoked && !settings.allow_reenrollment) {
                throw new HttpError(410, 'Global re-enrollment is disabled. Enable it in Enrollment settings or use an individual replacement bundle.');
            }
            if (!sameDevice.revoked && !options.canReplace?.(sameDevice.id)) {
                throw new HttpError(409, 'This gateway is still connected with its previous key. Stop the other connector, ' +
                    'or run the bundle again two minutes after it went offline.');
            }
            if (credentialOwner && credentialOwner !== sameDevice.id) {
                throw new HttpError(409, 'A different gateway already uses this device credential.');
            }
            db.prepare('DELETE FROM automatic_enrollment_devices WHERE gateway_id = ?').run(sameDevice.id);
            db.prepare('INSERT INTO automatic_enrollment_devices (tunnel_public_key, gateway_id) VALUES (?, ?)')
                .run(input.tunnelPublicKey, sameDevice.id);
            db.prepare('UPDATE enrollment_profiles SET token_hash = ? WHERE id = ?').run(deviceHash, sameDevice.id);
            const profile = db.prepare('SELECT * FROM enrollment_profiles WHERE id = ?').get(sameDevice.id);
            db.exec('COMMIT');
            return profile;
        }
        if (previousHash !== undefined) {
            throw new HttpError(403, 'The previous device credential did not identify an existing gateway in this request.');
        }
        if (credentialOwner) {
            throw new HttpError(409, 'A different gateway already uses this device credential.');
        }
        const occupied = id => db.prepare(`SELECT 1 FROM enrollment_profiles WHERE lower(id) = lower(?)
            UNION ALL SELECT 1 FROM gateways WHERE lower(id) = lower(?) LIMIT 1`).get(id, id);
        let id = base;
        const suffix = hash(input.tunnelPublicKey).slice(0, 8);
        for (let attempt = 0; occupied(id); attempt++) {
            id = base + '-' + suffix + (attempt ? '-' + attempt : '');
        }
        const used = new Set(excludedPorts);
        for (const row of db.prepare(`SELECT browser_port, web_tunnel_port, ssh_tunnel_port FROM enrollment_profiles
            UNION ALL SELECT browser_port, web_tunnel_port, ssh_tunnel_port FROM gateways`).all()) {
            for (const port of Object.values(row)) used.add(port);
        }
        const ports = [];
        const count = settings.port_end - settings.port_start + 1;
        const start = settings.next_port >= settings.port_start && settings.next_port <= settings.port_end
            ? settings.next_port : settings.port_start;
        for (let offset = 0; offset < count && ports.length < 3; offset++) {
            const port = settings.port_start + (start - settings.port_start + offset) % count;
            if (!used.has(port)) ports.push(port);
        }
        if (ports.length !== 3) throw new HttpError(503, 'The automatic enrollment port range is exhausted.');
        db.prepare(`INSERT INTO enrollment_profiles
            (id, name, web_host, web_port, browser_port, web_tunnel_port, ssh_tunnel_port, report_relay_port, token_hash, access_tags)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(id, id, settings.web_host, settings.web_port,
            ...ports, excludedPorts[0], deviceHash, settings.access_tags);
        db.prepare('INSERT INTO automatic_enrollment_devices (tunnel_public_key, gateway_id) VALUES (?, ?)')
            .run(input.tunnelPublicKey, id);
        db.prepare('UPDATE automatic_enrollment SET next_port = ? WHERE id = 1')
            .run(ports[2] === settings.port_end ? settings.port_start : ports[2] + 1);
        const profile = db.prepare('SELECT * FROM enrollment_profiles WHERE id = ?').get(id);
        db.exec('COMMIT');
        return profile;
    } catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
}

module.exports = {
    automaticSettings, saveAutomaticSettings, automaticIdentity, reserveAutomaticGateway,
    validTunnelKey, identityModes, interfacePattern
};
