'use strict';

const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const { BlockList, isIP } = require('node:net');
const { createHash, timingSafeEqual } = require('node:crypto');
const { createSecureContext } = require('node:tls');
const { validateRelay } = require('./relay-keys');
const { loadKey, decryptSecret } = require('./portal-database');
const { HttpError, logError } = require('./http-safety');
const { automaticSettings } = require('./automatic-enrollment');
const { relayPrivateKey } = require('./relay-management-key');
const { normalizeAccessTags, readAccessTags } = require('./access-tags');

const idPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const secretPattern = /^[a-f0-9]{64}$/i;
const profileFields = ['tokenHash', 'name', 'webHost', 'webPort', 'browserPort', 'webTunnelPort', 'sshTunnelPort',
    'reportRelayPort', 'webCaFile', 'accessTags'];
const automaticPath = '/api/enroll/automatic';
const automaticAccessTagsPath = automaticPath + '/access-tags';
const paths = new Set(['/api/enroll', automaticPath, automaticAccessTagsPath, '/api/enroll/lease', '/api/enroll/unregister']);
const webIdentityFields = ['webHttpsPort', 'webCertificateFingerprint'];
const leaseIdentityFields = ['hostname', 'publicIpv4', 'publicIpv6', 'publicIpv4ObservedAt', 'publicIpv6ObservedAt',
    'interfaceIp', ...webIdentityFields, 'tunnelWebPort'];
const publicIpClockAllowance = 60000;
const nonPublicIpv4 = new BlockList();
for (const [address, prefix] of [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
    ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
    ['203.0.113.0', 24], ['224.0.0.0', 3]
]) nonPublicIpv4.addSubnet(address, prefix);

const nonPublicIpv6 = new BlockList();
for (const [address, prefix] of [
    ['2001::', 23], ['2001:db8::', 32], ['3fff::', 20]
]) nonPublicIpv6.addSubnet(address, prefix, 'ipv6');

function reportedHostname(hostname) {
    if (typeof hostname !== 'string' || hostname.length > 254) throw new Error('Invalid gateway hostname.');
    const name = hostname.toLowerCase().replace(/\.$/, '');
    if (name.length > 253 || /[^a-z0-9.-]/.test(name) || !name.split('.').every(label => idPattern.test(label))) {
        throw new Error('Invalid gateway hostname.');
    }
    return name;
}

function reportedPublicIp(address, version) {
    if (address === null) return null;
    if (typeof address !== 'string' || address.length > 45 || isIP(address) !== version) {
        throw new Error('Invalid public IP address.');
    }
    if (version === 4) {
        if (nonPublicIpv4.check(address)) throw new Error('Expected a public IPv4 address.');
        return address;
    }
    if (!/^[23][0-9a-f]{3}:[0-9a-f:.]+$/i.test(address) || nonPublicIpv6.check(address, 'ipv6')) {
        throw new Error('Expected a public IPv6 address.');
    }
    // URL parses a literal only, so equivalent IPv6 spellings share one stored representation.
    return new URL('http://[' + address + ']').hostname.slice(1, -1);
}

function validPublicIpObservationTime(value, now = Date.now()) {
    return Number.isSafeInteger(value) && value > 0 && value <= now + publicIpClockAllowance;
}

function sanitizePublicIpReport(input, version, now) {
    const field = 'publicIpv' + version;
    const timestamp = field + 'ObservedAt';
    if (Object.hasOwn(input, field)) {
        try {
            input[field] = reportedPublicIp(input[field], version);
            if (input[field] === null) delete input[timestamp];
            if (!Object.hasOwn(input, timestamp) || validPublicIpObservationTime(input[timestamp], now)) return;
        } catch {
            // A lookup provider can return an invalid address. Keep the rest of the lease.
        }
        delete input[field];
    }
    delete input[timestamp];
}

function validReportedIp(value) {
    return typeof value === 'string' && value.length <= 45 && !value.includes('%') && isIP(value) !== 0;
}

function reportedPort(port) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid gateway HTTPS port.');
    return port;
}

function reportedCertificateFingerprint(value) {
    if (typeof value !== 'string' || (value.length !== 64 && value.length !== 95) ||
        !/^(?:[a-f0-9]{64}|(?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/i.test(value)) {
        throw new Error('Invalid gateway HTTPS certificate fingerprint.');
    }
    return value.replaceAll(':', '').toUpperCase().match(/../g).join(':');
}

function parseEnrollmentInput(body, route) {
    const input = JSON.parse(body);
    const automatic = route === automaticPath;
    const enrollment = route === '/api/enroll' || automatic;
    const required = enrollment ? ['id', 'sshFingerprint', 'tunnelPublicKey'] :
        route === automaticAccessTagsPath ? ['id', 'bundleSecret'] : ['id'];
    const optional = enrollment ? ['hostname', ...webIdentityFields,
        ...(automatic ? ['identityMode', 'identityValue', 'interfaceName', 'deviceSecret', 'previousDeviceSecret'] : [])] :
        route === '/api/enroll/lease' ? leaseIdentityFields : [];
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        required.some(field => typeof input[field] !== 'string') || !idPattern.test(input.id) ||
        Object.keys(input).some(field => !required.includes(field) && !optional.includes(field))) {
        throw new Error('Invalid enrollment body.');
    }

    if (route === automaticAccessTagsPath && !secretPattern.test(input.bundleSecret)) {
        throw new Error('Invalid reusable enrollment credential.');
    }
    if (Object.hasOwn(input, 'hostname')) input.hostname = reportedHostname(input.hostname);
    if (route === '/api/enroll/lease') {
        const now = Date.now();
        sanitizePublicIpReport(input, 4, now);
        sanitizePublicIpReport(input, 6, now);
    }
    if (Object.hasOwn(input, 'interfaceIp') && !validReportedIp(input.interfaceIp)) {
        throw new Error('Invalid gateway interface IP address.');
    }
    if (Object.hasOwn(input, 'webHttpsPort')) input.webHttpsPort = reportedPort(input.webHttpsPort);
    if (Object.hasOwn(input, 'webCertificateFingerprint')) {
        input.webCertificateFingerprint = reportedCertificateFingerprint(input.webCertificateFingerprint);
    }
    if (Object.hasOwn(input, 'tunnelWebPort')) input.tunnelWebPort = reportedPort(input.tunnelWebPort);
    if (automatic && input.identityMode === 'public-ipv4') {
        input.publicIpv4 = reportedPublicIp(input.identityValue, 4);
    }
    return input;
}

function parseConfig(contents) {
    return JSON.parse(contents.toString('utf8').replace(/^\uFEFF/, ''));
}

function unpreparedToken(tokenHash) {
    return tokenHash == null || tokenHash === '' || tokenHash === 'REPLACE_WITH_SHA256_DIGEST';
}

function readEnrollmentConfig(file) {
    if (!file) return;
    let settings;
    try {
        file = fs.realpathSync(file);
        settings = parseConfig(fs.readFileSync(file));
    } catch {
        throw new Error('Could not read the gateway enrollment configuration. Check the file path and JSON format.');
    }
    return createEnrollmentConfig(settings, path.dirname(file), file);
}

function createEnrollmentConfig(settings, directory, file) {
    const { listenHost = '127.0.0.1', port, tlsCertFile, tlsKeyFile, relay, gateways } = settings || {};
    if (!isIP(listenHost) || !Number.isInteger(port) || port < 1 || port > 65535 ||
        !gateways || typeof gateways !== 'object' || Array.isArray(gateways)) {
        throw new Error('Invalid enrollment listener or gateway profile configuration.');
    }
    const localPath = value => path.resolve(directory, value);
    const relayKey = fs.readFileSync(localPath(relay.hostPublicKeyFile), 'utf8').trim();
    const profiles = new Map();
    const claimedTokens = new Set();
    for (const [id, input] of Object.entries(gateways)) {
        if (!idPattern.test(id) || !input || typeof input !== 'object' || Array.isArray(input) ||
            Object.keys(input).some(field => !profileFields.includes(field))) {
            throw new Error('Invalid provisioning profile for ' + id + '.');
        }
        const { tokenHash, ...profile } = input;
        let digest;
        if (!unpreparedToken(tokenHash)) {
            if (typeof tokenHash !== 'string' || !secretPattern.test(tokenHash)) {
                throw new Error('Invalid enrollment tokenHash for ' + id + '.');
            }
            const canonicalHash = tokenHash.toLowerCase();
            if (claimedTokens.has(canonicalHash)) throw new Error('Each enrollment profile needs its own secret.');
            claimedTokens.add(canonicalHash);
            digest = Buffer.from(canonicalHash, 'hex');
        }
        if (profile.webCaFile) profile.webCaFile = localPath(profile.webCaFile);
        profile.accessTags = normalizeAccessTags(profile.accessTags);
        profiles.set(id, { settings: profile, tokenHash: digest });
    }

    const tls = { cert: fs.readFileSync(localPath(tlsCertFile)), key: fs.readFileSync(localPath(tlsKeyFile)), minVersion: 'TLSv1.2' };
    createSecureContext(tls);
    return {
        file, enrollmentCaFile: path.join(directory, 'enrollment-ca.pem'), listenHost, port, profiles,
        tls,
        relay: validateRelay({ ...relay, hostPublicKey: relayKey.split(/\s+/).slice(0, 2).join(' ') })
    };
}

function storedEnrollment(store) {
    const settings = store.db.prepare('SELECT * FROM enrollment_settings WHERE id = 1').get();
    if (!settings) return;
    const gateways = {};
    for (const row of store.db.prepare('SELECT * FROM enrollment_profiles').all()) {
        gateways[row.id] = {
            tokenHash: row.token_hash, name: row.name, webHost: row.web_host, webPort: row.web_port,
            browserPort: row.browser_port, webTunnelPort: row.web_tunnel_port, sshTunnelPort: row.ssh_tunnel_port,
            reportRelayPort: row.report_relay_port, ...(row.web_ca_file ? { webCaFile: row.web_ca_file } : {}),
            accessTags: readAccessTags(row.access_tags)
        };
    }
    const config = createEnrollmentConfig({
        listenHost: settings.listen_host, port: settings.port, tlsCertFile: settings.tls_cert_file,
        tlsKeyFile: settings.tls_key_file,
        relay: {
            platform: settings.relay_platform, target: settings.relay_target,
            hostPublicKeyFile: settings.relay_host_public_key_file,
            ...(settings.relay_auth === 'key' ? { privateKey: relayPrivateKey(store) } :
                { password: decryptSecret(loadKey(store.directory), settings.relay_password) })
        },
        gateways
    }, store.directory);
    config.enrollmentCaFile = settings.enrollment_ca_file;
    config.store = store;
    config.tokenLookup = store.db.prepare('SELECT token_hash FROM enrollment_profiles WHERE id = ?');
    return config;
}

async function setEnrollmentToken(config, id, secret, expectedHash) {
    if (typeof id !== 'string' || !idPattern.test(id) || typeof secret !== 'string' || !secretPattern.test(secret)) {
        return { status: 400, error: 'Use a gateway ID and a 64-character hexadecimal secret.' };
    }
    const profile = config?.profiles.get(id);
    if (!profile) return { status: 404, error: 'No enrollment profile for this gateway.' };
    if (config.tokenUpdatePending) return { status: 503, error: 'Another token update is in progress. Try again.' };
    config.tokenUpdatePending = true;
    try {
        const digest = createHash('sha256').update(secret).digest();
        const tokenHash = digest.toString('hex');
        const duplicate = config.store.db.prepare('SELECT id FROM enrollment_profiles WHERE token_hash = ? AND id != ?').get(tokenHash, id);
        if (duplicate || automaticSettings(config.store.db).token_hash === tokenHash) {
            return { status: 409, error: 'Choose a different secret for each gateway and reusable bundle.' };
        }
        const expected = expectedHash === undefined ? profile.tokenHash?.toString('hex') || null : expectedHash;
        const result = config.store.db.prepare('UPDATE enrollment_profiles SET token_hash = ? WHERE id = ? AND token_hash IS ?')
            .run(tokenHash, id, expected);
        if (!result.changes) return { status: 409, error: 'The gateway token changed. Retry with the current token.' };
        profile.tokenHash = digest;
        return { status: 204 };
    } catch (error) {
        logError('enrollment_token_update', error);
        return error.code === 'EBUSY'
            ? { status: 503, error: 'The enrollment database is busy. Try again.' }
            : { status: 500, error: 'Could not save the enrollment token.' };
    } finally {
        config.tokenUpdatePending = false;
    }
}

function requireActiveAutomaticBundle(config, digest) {
    const automatic = config.store && automaticSettings(config.store.db);
    if (!automatic?.enabled || !automatic.token_hash ||
        !timingSafeEqual(Buffer.from(automatic.token_hash, 'hex'), digest)) {
        throw new HttpError(401, 'Invalid reusable enrollment credential or automatic enrollment is disabled.');
    }
    if (automatic.token_expires_at && automatic.token_expires_at <= Date.now()) {
        throw new HttpError(401, 'This reusable enrollment bundle has expired. Ask an administrator for a new bundle.');
    }
    return automatic;
}

async function enrollmentRequest(req, config, handlers) {
    if (!paths.has(req.url)) return { status: 404, error: 'Unknown enrollment endpoint.' };
    if (req.method !== 'POST') return { status: 405, error: 'Use POST.' };
    const secret = /^Bearer ([a-f0-9]{64})$/i.exec(req.headers.authorization || '')?.[1];
    if (!secret) return { status: 401, error: 'Invalid enrollment credential.' };
    if (req.headers.origin || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '')) {
        return { status: 400, error: 'Send JSON from a gateway connector.' };
    }

    const body = await handlers.readBody(req);
    let input;
    try {
        input = parseEnrollmentInput(body, req.url);
    } catch {
        return { status: 400, error: 'Invalid enrollment request.' };
    }
    const digest = createHash('sha256').update(secret).digest();
    if (req.url === automaticPath) {
        requireActiveAutomaticBundle(config, digest);
        return handlers.automatic(input);
    }
    const profile = config.profiles.get(input.id);
    if (profile && config.store) {
        const row = config.tokenLookup.get(input.id);
        profile.tokenHash = row?.token_hash ? Buffer.from(row.token_hash, 'hex') : undefined;
    }
    if (!profile?.tokenHash || !timingSafeEqual(profile.tokenHash, digest)) return { status: 401, error: 'Invalid enrollment credential.' };
    if (req.url === automaticAccessTagsPath) {
        const bundleDigest = createHash('sha256').update(input.bundleSecret).digest();
        const automatic = requireActiveAutomaticBundle(config, bundleDigest);
        return handlers.applyBundleTags(input.id, readAccessTags(automatic.access_tags));
    }
    if (req.url === '/api/enroll/lease') {
        const { id, ...identity } = input;
        return handlers.lease(id, identity);
    }
    if (req.url === '/api/enroll/unregister') return handlers.unregister(input.id);
    return handlers.enroll(input, profile.settings);
}

function startEnrollmentServer(config, handlers) {
    const server = https.createServer({ ...config.tls, requestTimeout: 15000, headersTimeout: 10000 }, async (req, res) => {
        let result;
        try {
            result = await enrollmentRequest(req, config, handlers);
        } catch (error) {
            if (error instanceof HttpError) {
                result = { status: error.status, error: error.message };
            } else {
                logError('enrollment', error);
                result = { status: 500, error: 'Enrollment request failed.' };
            }
        }
        const headers = { 'Cache-Control': 'no-store' };
        if (result.invite) {
            res.writeHead(result.status, { ...headers, 'Content-Type': 'text/plain; charset=utf-8' }).end(result.invite);
        } else if (result.status === 204) {
            res.writeHead(204, headers).end();
        } else {
            res.writeHead(result.status, { ...headers, 'Content-Type': 'application/json' }).end(JSON.stringify({ error: result.error }));
        }
    });
    server.listen(config.port, config.listenHost, () => {
        console.log('Gateway HTTPS enrollment listening on ' + config.listenHost + ' port ' + config.port);
    });
    return server;
}

module.exports = { readEnrollmentConfig, createEnrollmentConfig, storedEnrollment, setEnrollmentToken, startEnrollmentServer,
    validReportedIp, validPublicIpObservationTime };
