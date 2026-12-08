'use strict';

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, createHash, timingSafeEqual, X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const { isIP } = require('node:net');
const { checkServerIdentity } = require('node:tls');
const { storedEnrollment, setEnrollmentToken, startEnrollmentServer, validReportedIp,
    validPublicIpObservationTime } = require('./enrollment');
const { filenamePattern: bundleFilename, prepareEnrollmentBundle, readIndividualEnrollmentBundle } = require('./enrollment-bundle');
const { openDatabase, normalizeUsername } = require('./portal-database');
const { PortalAuth, userRoles } = require('./portal-auth');
const { PortalGroups } = require('./portal-groups');
const { normalizeAccessTags, readAccessTags, changeAccessTags } = require('./access-tags');
const { PortalSessions } = require('./portal-sessions');
const { GatewayRegistry } = require('./gateway-registry');
const { profileSettings, saveProfile, saveSettings } = require('./enrollment-database');
const { automaticSettings, reserveAutomaticGateway, validTunnelKey, identityModes } = require('./automatic-enrollment');
const { probeGatewayCertificate, certificateForGateway, certificateForEnrolledGateway } = require('./gateway-web-certificate');
const { remoteBrowserOrigins } = require('./gateway-browser-origins');
const { setRelayKey } = require('./relay-keys');
const { pipeline } = require('node:stream');
const httpProxy = require('http-proxy');
const { Client } = require('ssh2');
const { WebSocketServer, WebSocket } = require('ws');
const { readBody, HttpError, requestFailure, serverOptions, logError } = require('./http-safety');
const { AuditLog } = require('./audit-log');
const { ApiTokens, scopes: apiScopes } = require('./api-tokens');
const { GatewayStatus, listeningPorts } = require('./gateway-status');
const { Alerts, AlertError } = require('./alerts');
const { ensureRelayKey } = require('./relay-management-key');
const { writePrivateFile } = require('./enrollment-config-store');
const totp = require('./totp');

// The portal runs on Linux only (normally in its Docker container). Other platforms lack the file
// permission protections the portal relies on; GATEWAY_DEVELOPMENT_PLATFORM=true allows them for development tests.
if (process.platform !== 'linux' && process.env.GATEWAY_DEVELOPMENT_PLATFORM !== 'true') {
    throw new Error('The Gateway Access portal runs on Linux only. Install it with Docker (see docs/admin/admin-guide.md).');
}

const store = openDatabase();
const auth = new PortalAuth(store.db, store.directory);
const portalGroups = new PortalGroups(store.db);
const audit = new AuditLog(store.db);
const apiTokens = new ApiTokens(store.db);
const automaticEnrollmentDevice = store.db.prepare('SELECT 1 FROM automatic_enrollment_devices WHERE gateway_id = ? AND tunnel_public_key = ?');
const gatewayFile = process.env.GATEWAYS_FILE || 'gateways.json';
const registry = new GatewayRegistry(store.db);
const gateways = [];
const hexSecret = /^[a-f0-9]{64}$/i;
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const hostname = value => value.length <= 253 && value.split('.').every(part => label.test(part));
const validPort = port => Number.isInteger(port) && port >= 1 && port <= 65535;
const defaultEnrollmentPort = 8443;
// Deprecated: a single full-power token from the environment. Prefer named, scoped tokens (Enrollment > API tokens).
const registrationToken = process.env.GATEWAY_REGISTRATION_TOKEN || undefined;
if (registrationToken && !hexSecret.test(registrationToken)) {
    throw new Error('GATEWAY_REGISTRATION_TOKEN must be a 32-byte hex secret.');
}
const positiveInteger = (name, fallback, max) => {
    const value = process.env[name] ? Number(process.env[name]) : fallback;
    if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new Error(name + ' must be an integer from 1 to ' + max + '.');
    return value;
};
// Access Control Policy: privileged inactivity timeout of at most 15 minutes, sessions of at most 12 hours.
const idleTimeout = positiveInteger('PORTAL_IDLE_TIMEOUT_MINUTES', 15, 15) * 60000;
const sessionLifetime = positiveInteger('PORTAL_SESSION_HOURS', 8, 12) * 3600000;
const maxTerminalsPerUser = positiveInteger('GATEWAY_MAX_TERMINALS_PER_USER', 10, 1000);
const requireMfa = process.env.PORTAL_REQUIRE_MFA === 'true';
const apiPort = process.env.GATEWAY_API_PORT ? Number(process.env.GATEWAY_API_PORT) : undefined;
// Each local-mode gateway gets its own loopback address, so gateway web UIs cannot share or plant cookies.
const loopbackIsolation = process.env.GATEWAY_LOOPBACK_ISOLATION !== 'false';
const registrationCa = process.env.GATEWAY_REGISTRATION_CA_FILE;
let registrationBusy = false;
let tokenBundleUpdatePending = false;
let automaticBundleRevocations = 0;
const portalPort = process.env.PORTAL_PORT ? Number(process.env.PORTAL_PORT) : 8080;
if (!validPort(portalPort)) throw new Error('PORTAL_PORT must be a valid port.');
if (apiPort !== undefined && (!validPort(apiPort) || apiPort === portalPort)) {
    throw new Error('GATEWAY_API_PORT must be a valid port other than PORTAL_PORT.');
}
const publicOrigin = process.env.PORTAL_PUBLIC_ORIGIN;
let publicUrl;
if (publicOrigin) {
    try {
        publicUrl = new URL(publicOrigin);
    } catch {
        throw new Error('PORTAL_PUBLIC_ORIGIN must be an HTTPS origin.');
    }
    if (publicUrl.protocol !== 'https:' || publicUrl.username || publicUrl.password ||
        publicUrl.pathname !== '/' || publicUrl.search || publicUrl.hash ||
        !(hostname(publicUrl.hostname) || isIP(publicUrl.hostname.replace(/^\[(.*)\]$/, '$1')) === 6)) {
        throw new Error('PORTAL_PUBLIC_ORIGIN must be an HTTPS origin such as https://portal.example.com.');
    }
}
const remoteAccess = Boolean(publicUrl);
const portalOrigin = publicUrl ? publicUrl.origin : 'http://localhost:' + portalPort;
const portalHost = new URL(portalOrigin).host;
let remoteOrigins;
if (remoteAccess) {
    try {
        remoteOrigins = remoteBrowserOrigins(publicUrl, {
            domain: process.env.GATEWAY_PUBLIC_DOMAIN, hostsFile: process.env.GATEWAY_PUBLIC_HOSTS_FILE
        });
    } catch (error) {
        console.warn('Remote gateway web access disabled. ' + error.message);
    }
}
const maxTerminals = process.env.GATEWAY_MAX_TERMINALS ? Number(process.env.GATEWAY_MAX_TERMINALS) : 100;
if (!Number.isSafeInteger(maxTerminals) || maxTerminals < 1) {
    throw new Error('GATEWAY_MAX_TERMINALS must be a positive integer.');
}
const addressPort = process.env.GATEWAY_ADDRESS_PORT ? Number(process.env.GATEWAY_ADDRESS_PORT) : undefined;
if (addressPort !== undefined && (!validPort(addressPort) || [portalPort, apiPort].includes(addressPort))) {
    throw new Error('GATEWAY_ADDRESS_PORT must be a valid port other than 8080.');
}
const projectDirectory = path.resolve(__dirname, '..');
const defaultEnrollmentFile = path.join(projectDirectory, 'GatewayAccess', 'enrollment.json');
const enrollmentFile = process.env.GATEWAY_ENROLLMENT_DISABLED === 'true' ? undefined : process.env.GATEWAY_ENROLLMENT_CONFIG ||
    (fs.existsSync(defaultEnrollmentFile) ? defaultEnrollmentFile : undefined);
const enrollment = process.env.GATEWAY_ENROLLMENT_DISABLED === 'true' ? undefined : storedEnrollment(store);
if (!enrollment && enrollmentFile) {
    throw new Error('Enrollment JSON is not used by the portal. Stop the portal and run node Import-Enrollment.js with its path.');
}
if (enrollment && [portalPort, addressPort, apiPort].includes(enrollment.port)) {
    throw new Error('Use a separate port for gateway HTTPS enrollment.');
}
const enrollmentRelay = enrollment && {
    target: enrollment.relay.target,
    hostPublicKey: enrollment.relay.hostPublicKey,
    platform: enrollment.relay.platform
};
const webProxies = new Map();
const pendingWebTrust = new Map();
const terminalSessions = new Map();
const addressReports = new Map();
const identityWriteFailures = new Set();
const reportFreshness = 60000;
const publicIpFreshness = 10 * 60000;
// Last successful connector lease per gateway (in memory; the connector renews about every 15 seconds).
const leaseSeen = new Map();
const sessions = new PortalSessions(idleTimeout, sessionLifetime);
const gatewayStatus = new GatewayStatus(store.db);
const alerts = new Alerts(store, { origin: portalOrigin });
audit.listeners.push(entry => alerts.publish(entry));
// Wait this long after the previous connector's last lease before replacing its key.
const rekeyOfflineMs = 120000;
const tunnelCheckMs = 30000;
const launches = new Map();
const token = () => randomBytes(32).toString('hex');
const digest = value => createHash('sha256').update(value).digest();
const escape = value => String(value).replace(/[&<>"']/g, char =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
// Every event is persisted in the audit log and written to stdout as a JSON line.
const logEvent = (event, gatewayId, username, extra = {}) => audit.record(event, { actor: username, gatewayId, ...extra });

const gatewayHttpsPort = gateway => validPort(gateway.webHttpsPort) ? gateway.webHttpsPort : gateway.webPort;
const localPorts = gateway => [gateway.browserPort, gateway.webTunnelPort, gateway.sshTunnelPort];
// 127.1.x.y is unique per browser port and never 127.0.0.1, where the portal itself listens.
const loopbackAddress = gateway => loopbackIsolation ?
    '127.1.' + (gateway.browserPort >> 8) + '.' + (gateway.browserPort & 255) : '127.0.0.1';

const registrationFields = ['id', 'name', 'webHost', 'webPort', 'browserPort', 'webTunnelPort', 'sshTunnelPort', 'sshFingerprint'];
const enrollmentFields = ['tunnelPublicKey', 'reportRelayPort'];
const identityFields = ['hostname', 'webHttpsPort', 'webCertificateFingerprint'];
const publicIpFields = ['publicIpv4', 'publicIpv6'];

function tunnelAuthorizedKey(gateway) {
    const { webTunnelPort, sshTunnelPort, reportRelayPort, tunnelPublicKey } = gateway;
    return 'restrict,port-forwarding,command="exit 1",' +
        'permitlisten="127.0.0.1:' + webTunnelPort + '",permitlisten="127.0.0.1:' + sshTunnelPort + '",' +
        'permitopen="127.0.0.1:' + reportRelayPort + '" ' + tunnelPublicKey + ' gateway-access-' + gateway.id;
}

function validateGateway(gateway, existing) {
    if (typeof gateway.id !== 'string' || !label.test(gateway.id.toLowerCase()) ||
        typeof gateway.name !== 'string' || !gateway.name.trim() || gateway.name.length > 120 ||
        (typeof gateway.webHost !== 'string' || !hostname(gateway.webHost.toLowerCase())) || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(gateway.sshFingerprint)) {
        throw new Error('Invalid gateway ID, name, web hostname, or SSH fingerprint.');
    }
    if (gateway.addressTokenHash !== undefined &&
        (typeof gateway.addressTokenHash !== 'string' || !hexSecret.test(gateway.addressTokenHash))) {
        throw new Error('addressTokenHash must be a SHA-256 hex digest.');
    }
    if (enrollmentFields.some(field => gateway[field] !== undefined)) {
        if (!validTunnelKey(gateway.tunnelPublicKey)) throw new Error('Provide a canonical Ed25519 tunnel public key.');
        // The tunnel key may open this relay port, so it must never be another gateway's tunnel or browser port.
        if (!validPort(gateway.reportRelayPort) ||
            [portalPort, apiPort, ...localPorts(gateway)].includes(gateway.reportRelayPort) ||
            existing.some(entry => localPorts(entry).includes(gateway.reportRelayPort))) {
            throw new Error('Invalid relay address-report port.');
        }
        if (existing.some(entry => entry.tunnelPublicKey === gateway.tunnelPublicKey)) {
            throw new Error('Duplicate gateway tunnel public key.');
        }
    }
    const ports = localPorts(gateway);
    if (![...ports, gateway.webPort].every(validPort)) {
        throw new Error('Invalid gateway port.');
    }
    if (new Set(ports).size !== ports.length || ports.includes(portalPort) || ports.includes(addressPort) ||
        ports.includes(enrollment?.port) || ports.includes(apiPort) ||
        existing.some(entry => entry.id.toLowerCase() === gateway.id.toLowerCase() || localPorts(entry).some(port => ports.includes(port)) ||
            ports.includes(entry.reportRelayPort))) {
        throw new Error('Duplicate gateway ID or local port.');
    }
}

function loadGatewayCa(gateway) {
    if (gateway.webTrustedCertificate) {
        const certificate = new X509Certificate(gateway.webTrustedCertificate);
        gateway.ca = gateway.webCertificateTrust === 'enrollment' ?
            certificateForEnrolledGateway(certificate, certificate.fingerprint256) :
            certificateForGateway(certificate, gateway.webTrustedHost);
        gateway.webPin = digest(certificate.raw);
    } else if (gateway.webCaFile) {
        gateway.ca = fs.readFileSync(gateway.webCaFile);
    }
}

const gatewaysById = new Map();
const claimedPorts = new Set();
const claimedKeys = new Set();
const migration = registry.initialize(gatewayFile, gateway => validateGateway(gateway, []), Boolean(process.env.GATEWAYS_FILE));
if (migration.imported) logEvent('gateway_registry_migrated');
gateways.push(...registry.all());
for (const gateway of gateways) {
    validateGateway(gateway, []);
    if (gatewaysById.has(gateway.id.toLowerCase()) || localPorts(gateway).some(port => claimedPorts.has(port)) ||
        (gateway.tunnelPublicKey && claimedKeys.has(gateway.tunnelPublicKey))) {
        throw new Error('Duplicate gateway ID, local port, or tunnel public key.');
    }
    gatewaysById.set(gateway.id.toLowerCase(), gateway);
    for (const port of localPorts(gateway)) claimedPorts.add(port);
    if (gateway.tunnelPublicKey) claimedKeys.add(gateway.tunnelPublicKey);
    try {
        loadGatewayCa(gateway);
    } catch (error) {
        gateway.caUnavailable = true;
        console.warn('Gateway ' + gateway.id + ': HTTPS disabled because its CA file could not be read (' + error.code + ').');
    }
}

function saveAddressReport(gateway, ip) {
    if (addressReports.get(gateway.id)?.ip !== ip) {
        try {
            registry.saveAddress(gateway, ip);
        } catch (error) {
            logError('gateway_address_write', error, gateway.id);
            return false;
        }
    }
    addressReports.set(gateway.id, { ip, receivedAt: Date.now() });
    return true;
}

for (const record of registry.addresses()) {
    addressReports.set(record.gateway_id, { ip: record.ip, receivedAt: 0 });
}

function json(res, status, body) {
    securityHeaders(res);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
}

function findGateway(id) {
    return typeof id === 'string' ? gatewaysById.get(id.toLowerCase()) : undefined;
}

function findEnrollmentGateway(id) {
    // Device credentials belong to the exact profile ID, even in a database with legacy case variants.
    const gateway = findGateway(id);
    return gateway?.id === id ? gateway : undefined;
}

function activeGateway(id) {
    const gateway = findGateway(id);
    return gateway && !gateway.revoked && !gateway.accessPending ? gateway : undefined;
}

function gatewayRecord(gateway) {
    const { ca, caUnavailable, access, webPin, ...record } = gateway;
    return record;
}

function replaceGateway(gateway, changes) {
    const record = { ...gatewayRecord(gateway), ...changes };
    registry.replace(record);
    Object.assign(gateway, changes);
}

function updateGatewayIdentity(gateway, report) {
    const changes = Object.fromEntries(identityFields
        .filter(field => Object.hasOwn(report, field) && gateway[field] !== report[field])
        .map(field => [field, report[field]]));
    for (const field of publicIpFields) {
        if (!Object.hasOwn(report, field)) continue;
        const address = report[field];
        const timestamp = field + 'ObservedAt';
        const observedAt = report[timestamp];
        const previousObservation = gateway[timestamp];
        if (observedAt <= previousObservation && validPublicIpObservationTime(previousObservation)) continue;
        if (gateway[field] !== address) changes[field] = address;
        else if (observedAt === undefined && address !== null) continue;
        if (previousObservation !== observedAt) changes[timestamp] = observedAt;
    }
    if (changes.webHttpsPort && changes.webHttpsPort !== gatewayHttpsPort(gateway) &&
        !Object.hasOwn(report, 'webCertificateFingerprint')) {
        changes.webCertificateFingerprint = null;
    }
    if (!Object.keys(changes).length) return;
    try {
        replaceGateway(gateway, changes);
        identityWriteFailures.delete(gateway.id);
    } catch (error) {
        if (!identityWriteFailures.has(gateway.id)) {
            logError('gateway_identity_write', error, gateway.id);
            identityWriteFailures.add(gateway.id);
        }
    }
}

async function addGateway(record) {
    const listener = remoteAccess ? null : startWebProxy(record);
    try {
        if (listener) await once(listener, 'listening');
        registry.add(gatewayRecord(record));
        gateways.push(record);
        gatewaysById.set(record.id.toLowerCase(), record);
    } catch (error) {
        if (listener?.listening) listener.close();
        else if (listener) webProxies.get(record.id)?.shutdown();
        throw error;
    }
}

function sameRelay(binding) {
    return enrollmentRelay && binding && Object.keys(enrollmentRelay).every(field => binding[field] === enrollmentRelay[field]);
}

function failure(status, error) {
    return { status, error };
}

async function enrollGatewayOnce(input, settings, automatic, context) {
    if (registrationBusy) return failure(503, 'Another gateway change is in progress. Retry shortly.');
    registrationBusy = true;
    try {
        if (automatic) {
            try {
                const profile = reserveAutomaticGateway(store.db, input, [addressPort || enrollment.port, portalPort, enrollment.port],
                    { canReplace: gatewayOffline });
                settings = profileSettings(profile);
                delete settings.tokenHash;
                enrollment.profiles.set(profile.id, { settings, tokenHash: Buffer.from(profile.token_hash, 'hex') });
                const { identityMode, identityValue, interfaceName, deviceSecret, previousDeviceSecret, ...report } = input;
                input = { ...report, id: profile.id };
            } catch (error) {
                if (error instanceof HttpError) return failure(error.status, error.message);
                logError('enrollment', error);
                return failure(503, 'Could not reserve an automatic gateway identity and ports.');
            }
        }
        context.id = input.id;
        let gateway = findGateway(input.id);
        const reactivating = Boolean(automatic && gateway?.revoked);
        // Automatic recovery requires the existing device credential and an offline registration.
        const rekeying = Boolean(automatic && gateway && !gateway.revoked && gateway.tunnelPublicKey &&
            gateway.tunnelPublicKey !== input.tunnelPublicKey);
        if (gateway?.revoked && !reactivating) return failure(410, 'This gateway was unregistered.');
        const record = { ...settings, ...input };
        if (gateway && (
            registrationFields.some(field => gateway[field] !== record[field]) ||
            (!reactivating && !rekeying && (enrollmentFields.some(field => gateway[field] !== undefined && gateway[field] !== record[field]) ||
                (gateway.relayBinding && !sameRelay(gateway.relayBinding)))))) {
            return failure(409, 'Gateway ID already has a different configuration, key, or relay.');
        }
        try {
            validateGateway(record, gateways.filter(entry => entry !== gateway));
        } catch (error) {
            return failure(error.message.startsWith('Duplicate') ? 409 : 400, error.message);
        }
        try {
            if (!gateway || (settings.webCaFile && !gateway.webTrustedCertificate)) loadGatewayCa(record);
        } catch (error) {
            if (error.code !== 'ENOENT' || (gateway && !gateway.caUnavailable)) {
                return failure(503, 'Configured gateway CA is unavailable.');
            }
            record.caUnavailable = true;
            if (!gateway) console.warn('Gateway ' + input.id + ': HTTPS disabled until its configured CA file is present.');
        }

        if (rekeying) {
            try {
                replaceGateway(gateway, { relayKeyRemovalPending: Boolean(gateway.relayBinding) });
            } catch (error) {
                logError('enrollment', error, gateway.id);
                return failure(503, 'Could not prepare the key replacement. Retry the enrollment.');
            }
            disconnectGateway(gateway);
            const cleanup = await removeGatewayRelayKey(gateway);
            if (cleanup.status !== 204) return cleanup;
            try {
                replaceGateway(gateway, { enrollmentPending: true, accessPending: true });
            } catch (error) {
                logError('enrollment', error, gateway.id);
                return failure(503, 'Could not prepare the key replacement. Retry the enrollment.');
            }
        }
        if (reactivating) {
            const cleanup = await removeGatewayRelayKey(gateway);
            if (cleanup.status !== 204) return cleanup;
            try {
                replaceGateway(gateway, { enrollmentPending: true, accessPending: true });
            } catch (error) {
                logError('enrollment', error, gateway.id);
                return failure(503, 'Could not prepare global re-enrollment. Retry with the same gateway key.');
            }
        }
        const created = !gateway;
        if (gateway && settings.webCaFile && !gateway.webTrustedCertificate && !record.caUnavailable &&
            (gateway.webCaFile !== record.webCaFile || gateway.caUnavailable)) {
            try {
                replaceGateway(gateway, { webCaFile: record.webCaFile });
            } catch {
                return failure(503, 'Could not save the configured gateway CA.');
            }
            gateway.ca = record.ca;
            gateway.caUnavailable = false;
            webProxies.get(gateway.id)?.refreshAgent();
        }

        if (!gateway?.relayBinding || gateway.enrollmentPending) {
            const changes = {
                tunnelPublicKey: record.tunnelPublicKey,
                reportRelayPort: record.reportRelayPort,
                relayBinding: enrollmentRelay,
                enrollmentPending: true,
                ...(gateway?.relayBinding ? {} : { enrollmentTags: normalizeAccessTags(settings.accessTags) })
            };
            try {
                if (gateway) replaceGateway(gateway, changes);
                else {
                    Object.assign(record, changes, { accessPending: true });
                    await addGateway(record);
                    gateway = record;
                }
            } catch (error) {
                return error.code === 'EADDRINUSE' ? failure(409, 'Browser port is already in use.') :
                    failure(503, 'Could not save gateway enrollment.');
            }
            try {
                await setRelayKey(enrollment.relay, tunnelAuthorizedKey(gateway), true);
            } catch (error) {
                console.warn('Gateway ' + gateway.id + ' relay key installation failed:', error.message);
                return failure(502, 'Relay key installation failed. Retry with the same gateway key.');
            }
            if (reactivating && !remoteAccess && !webProxies.has(gateway.id)) {
                try {
                    await once(startWebProxy(gateway), 'listening');
                } catch (error) {
                    webProxies.get(gateway.id)?.shutdown();
                    logError('enrollment', error, gateway.id);
                    return failure(error.code === 'EADDRINUSE' ? 409 : 503, 'Could not restore the gateway browser listener. Check its port and retry.');
                }
            }
            try {
                replaceGateway(gateway, {
                    enrollmentPending: false, accessPending: false,
                    ...(reactivating ? { revoked: false, revokedTokenHash: undefined, resetTokenHash: undefined } : {})
                });
            } catch (error) {
                logError('enrollment', error, gateway.id);
                if (reactivating) webProxies.get(gateway.id)?.shutdown();
                return failure(503, 'Could not activate gateway. Retry the enrollment.');
            }
        }

        updateGatewayIdentity(gateway, input);
        const { target, hostPublicKey } = enrollment.relay;
        const invite = ['gateway-access-v1', gateway.id, target, hostPublicKey,
            gateway.webTunnelPort, gateway.sshTunnelPort, gatewayHttpsPort(gateway)].join('\n') + '\n';
        const outcome = reactivating ? 'gateway_reenrolled' : rekeying ? 'gateway_rekeyed' : 'gateway_enrolled';
        logEvent(outcome, gateway.id, undefined, rekeying ? { detail: 'Tunnel key replaced on re-enrollment' } : {});
        gatewayStatus.enrollment(gateway.id, outcome);
        return { status: created ? 201 : 200, invite };
    } finally {
        registrationBusy = false;
    }
}

// Records the outcome of every enrollment attempt for a known gateway, so the portal shows why the last one failed.
async function enrollGateway(input, settings, automatic = false) {
    const context = {};
    const result = await enrollGatewayOnce(input, settings, automatic, context);
    if (result.status >= 400 && context.id && (findGateway(context.id) || enrollment?.profiles.has(context.id))) {
        gatewayStatus.enrollment(context.id, 'enrollment_failed', 'HTTP ' + result.status + ': ' + result.error);
    }
    return result;
}

function lastLease(gateway) {
    return leaseSeen.get(gateway.id) ?? gatewayStatus.get(gateway.id).last_lease_at ?? undefined;
}

// undefined when the tunnel state cannot be read (no /proc), otherwise whether both tunnel ports are listening.
function tunnelUp(gateway, ports = listeningPorts()) {
    return ports && ports.has(gateway.webTunnelPort) && ports.has(gateway.sshTunnelPort);
}

function gatewayOffline(id) {
    const gateway = findGateway(id);
    if (!gateway) return true;
    return tunnelUp(gateway) !== true && Date.now() - (lastLease(gateway) || 0) > rekeyOfflineMs;
}

// Tunnel state per enrolled gateway, and alerts when a tunnel stays down longer than the configured delay.
function checkTunnels(now = Date.now()) {
    const ports = listeningPorts();
    if (ports) {
        const delay = alerts.tunnelDownMs();
        for (const gateway of gateways) {
            if (gateway.revoked || !gateway.relayBinding || gateway.enrollmentPending) continue;
            const alert = gatewayStatus.observe(gateway.id, tunnelUp(gateway, ports), delay, now);
            if (alert) {
                logEvent('gateway_tunnel_' + alert.event, gateway.id, undefined, { detail: (alert.event === 'up' ?
                    'Tunnel restored after ' : 'Tunnel down for ') + duration(now - alert.since) });
            }
        }
    }
    gatewayStatus.flush();
}

function duration(milliseconds) {
    const minutes = Math.max(0, Math.round(milliseconds / 60000));
    if (minutes < 60) return minutes + ' min';
    const hours = Math.floor(minutes / 60);
    return hours < 48 ? hours + ' h ' + (minutes % 60) + ' min' : Math.round(hours / 24) + ' days';
}

function usesEnrollmentWebTrust(gateway) {
    return Boolean(gateway.relayBinding && gateway.webCertificateFingerprint &&
        (gateway.webCertificateTrust === 'enrollment' ||
            (!gateway.webTrustedCertificate && (!gateway.webCaFile || gateway.caUnavailable))));
}

function enrolledWebTrustIsCurrent(gateway) {
    return gateway.webCertificateTrust === 'enrollment' && !gateway.caUnavailable && gateway.webPin &&
        gateway.webPin.toString('hex') === gateway.webCertificateFingerprint?.replaceAll(':', '').toLowerCase();
}

async function ensureEnrollmentWebTrust(gateway, inspectedCertificate) {
    if (!usesEnrollmentWebTrust(gateway)) return false;
    if (enrolledWebTrustIsCurrent(gateway)) return true;
    if (pendingWebTrust.has(gateway.id)) return pendingWebTrust.get(gateway.id);
    const fingerprint = gateway.webCertificateFingerprint;
    const port = gatewayHttpsPort(gateway);
    const pending = (async () => {
        try {
            const certificate = inspectedCertificate || await probeGatewayCertificate(gateway);
            const pem = certificateForEnrolledGateway(certificate, fingerprint);
            if (activeGateway(gateway.id) !== gateway || !usesEnrollmentWebTrust(gateway) ||
                gateway.webCertificateFingerprint !== fingerprint || gatewayHttpsPort(gateway) !== port) return false;
            replaceGateway(gateway, {
                webTrustedCertificate: pem, webTrustedHost: undefined, webCertificateTrust: 'enrollment'
            });
            gateway.ca = pem;
            gateway.webPin = digest(certificate.raw);
            gateway.caUnavailable = false;
            webProxies.get(gateway.id)?.refreshAgent();
            return true;
        } catch {
            // The tunnel may still be starting. A later authenticated lease or web launch retries.
            return false;
        }
    })();
    pendingWebTrust.set(gateway.id, pending);
    try {
        return await pending;
    } finally {
        pendingWebTrust.delete(gateway.id);
    }
}

function gatewayLease(id, identity = {}) {
    const gateway = findEnrollmentGateway(id);
    if (gateway?.revoked) return failure(410, 'This gateway was unregistered.');
    if (!gateway?.relayBinding || gateway.enrollmentPending) return failure(404, 'Gateway enrollment is incomplete.');
    updateGatewayIdentity(gateway, identity);
    if (identity.interfaceIp !== undefined) saveAddressReport(gateway, identity.interfaceIp);
    leaseSeen.set(gateway.id, Date.now());
    gatewayStatus.lease(gateway.id);
    if (identity.tunnelWebPort !== undefined && identity.tunnelWebPort !== gatewayHttpsPort(gateway)) {
        return failure(409, 'Gateway HTTPS port changed. Refresh enrollment to update the tunnel.');
    }
    void ensureEnrollmentWebTrust(gateway);
    return { status: 204 };
}

function disconnectGateway(gateway) {
    gateway.access?.clear();
    for (const [key, launch] of launches) {
        if (launch.gateway === gateway) launches.delete(key);
    }
    for (const socket of terminalSessions.get(gateway.id) || []) socket.terminate();
    const proxy = webProxies.get(gateway.id);
    if (proxy) {
        proxy.shutdown();
    }
}

async function removeGatewayRelayKey(gateway) {
    if (!gateway.relayKeyRemovalPending) return { status: 204 };
    if (!sameRelay(gateway.relayBinding)) {
        return failure(503, 'Portal access is disabled. Restore the original relay configuration and retry key removal.');
    }
    try {
        await setRelayKey(enrollment.relay, tunnelAuthorizedKey(gateway), false);
        replaceGateway(gateway, { relayKeyRemovalPending: false });
    } catch (error) {
        logError('enrollment', error, gateway.id);
        return failure(502, 'Portal access is disabled. Relay key removal failed and can be retried.');
    }
    return { status: 204 };
}

async function unregisterGateway(id, actor) {
    if (registrationBusy) return failure(503, 'Another gateway change is in progress. Retry shortly.');
    const gateway = findGateway(id);
    if (!gateway) return failure(404, 'Gateway was never registered.');
    registrationBusy = true;
    try {
        if (!gateway.revoked) {
            try {
                replaceGateway(gateway, {
                    revoked: true,
                    revokedTokenHash: enrollment?.profiles.get(gateway.id)?.tokenHash?.toString('hex'),
                    relayKeyRemovalPending: Boolean(gateway.relayBinding)
                });
            } catch {
                return failure(503, 'Could not save gateway revocation.');
            }
            disconnectGateway(gateway);
        }
        const cleanup = await removeGatewayRelayKey(gateway);
        if (cleanup.status !== 204) return cleanup;
        logEvent('gateway_unregistered', gateway.id, actor);
        return { status: 204 };
    } finally {
        registrationBusy = false;
    }
}

function unregisterEnrollmentGateway(id) {
    const gateway = findEnrollmentGateway(id);
    if (!gateway) return failure(404, 'Gateway was never registered.');
    return unregisterGateway(gateway.id, 'gateway-connector');
}

// Bundle downloads and group administration require explicitly scoped tokens.
const legacyApiScopes = apiScopes.filter(scope => !['bundles', 'groups'].includes(scope));

function apiCaller(req, scope) {
    const header = req.headers.authorization || '';
    if (registrationToken && legacyApiScopes.includes(scope) && timingSafeEqual(digest(header), digest('Bearer ' + registrationToken))) {
        return { actor: 'environment-token', scopes: legacyApiScopes, expiresAt: null };
    }
    const token = apiTokens.authorizeToken(header, scope);
    return token && { actor: 'api-token:' + token.name, tokenId: token.id, scopes: token.scopes, expiresAt: token.expiresAt };
}

function apiActor(req, scope) {
    return apiCaller(req, scope)?.actor;
}

async function registerGateway(req, res) {
    if (req.method !== 'POST') return json(res, 405, { error: 'Use POST.' });
    const actor = apiActor(req, 'register');
    if (!actor) return json(res, 401, { error: 'Invalid registration token.' });
    if (req.headers.origin || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '')) {
        return json(res, 400, { error: 'Send JSON from a provisioning client.' });
    }
    let input;
    try {
        input = JSON.parse(await readBody(req));
        const allowed = [...registrationFields, 'addressTokenHash', ...enrollmentFields];
        if (!input || registrationFields.some(key => !Object.hasOwn(input, key)) ||
            Object.keys(input).some(key => !allowed.includes(key)) ||
            Object.hasOwn(input, 'tunnelPublicKey') !== Object.hasOwn(input, 'reportRelayPort')) {
            throw new Error('Invalid fields.');
        }
    } catch (error) {
        if (error instanceof HttpError) throw error;
        return json(res, 400, { error: 'Invalid registration JSON or fields.' });
    }
    if (registrationBusy) return json(res, 503, { error: 'Registration in progress. Retry shortly.' });
    registrationBusy = true;
    try {
        const existing = findGateway(input.id);
        if (existing?.revoked) return json(res, 410, { error: 'This gateway was unregistered.' });
        const additions = existing ? enrollmentFields.filter(key => existing[key] === undefined && Object.hasOwn(input, key)) : [];
        if (existing && Object.keys(input).some(key => !additions.includes(key) && existing[key] !== input[key])) {
            return json(res, 409, { error: 'Gateway ID already has a different configuration.' });
        }

        const record = existing ? { ...gatewayRecord(existing), ...input } : input;
        if (!existing && registrationCa) record.webCaFile = registrationCa;
        try {
            validateGateway(record, gateways.filter(gateway => gateway !== existing));
            if (!existing) loadGatewayCa(record);
        } catch (error) {
            const status = error.code ? 500 : error.message.startsWith('Duplicate') ? 409 : 400;
            return json(res, status, { error: error.code ? 'Registration CA unavailable.' : error.message });
        }

        if (!existing) {
            try {
                await addGateway(record);
            } catch (error) {
                return json(res, error.code === 'EADDRINUSE' ? 409 : 500,
                    { error: error.code === 'EADDRINUSE' ? 'Browser port is already in use.' : 'Could not save gateway.' });
            }
        } else if (additions.length) {
            try {
                registry.replace(record);
            } catch {
                return json(res, 500, { error: 'Could not save gateway key enrollment.' });
            }
            Object.assign(existing, input);
        }

        if (!existing || additions.length) logEvent('gateway_registered', input.id, actor);
        const response = { id: input.id, registered: true };
        if (Object.hasOwn(input, 'tunnelPublicKey')) response.tunnelAuthorizedKey = tunnelAuthorizedKey(record);
        return json(res, existing ? 200 : 201, response);
    } finally {
        registrationBusy = false;
    }
}

async function receiveAddressReport(req, res) {
    const path = /^\/api\/gateways\/([a-z0-9-]{1,63})\/address$/.exec(req.url);
    if (!path) return json(res, 404, { error: 'Unknown address endpoint.' });
    if (req.method !== 'POST') return json(res, 405, { error: 'Use POST.' });

    const gateway = activeGateway(path[1]);
    const secret = /^Bearer ([a-f0-9]{64})$/i.exec(req.headers.authorization || '')?.[1];
    if (!secret || !gateway?.addressTokenHash ||
        !timingSafeEqual(digest(secret), Buffer.from(gateway.addressTokenHash, 'hex'))) {
        return json(res, 401, { error: 'Invalid gateway address credential.' });
    }
    if (req.headers.origin || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '')) {
        return json(res, 400, { error: 'Send JSON from a gateway connector.' });
    }

    let ip;
    try {
        const report = JSON.parse(await readBody(req));
        if (Object.keys(report).length !== 1 || !validReportedIp(report.ip)) throw new Error('Invalid IP.');
        ip = report.ip;
    } catch (error) {
        if (error instanceof HttpError) throw error;
        return json(res, 400, { error: 'Provide a single IPv4 or IPv6 address in ip.' });
    }
    if (!saveAddressReport(gateway, ip)) {
        return json(res, 503, { error: 'Could not save the gateway address. Retry shortly.' });
    }
    return json(res, 200, { id: gateway.id, ip });
}

const enrollmentOutcomes = {
    gateway_enrolled: 'Enrolled', gateway_reenrolled: 'Re-enrolled', gateway_rekeyed: 'Re-enrolled with a new tunnel key',
    enrollment_failed: 'Last attempt failed'
};

function timestamp(at) {
    return new Date(at).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

// Status for scripts and the details view: enrollment outcome, last lease and tunnel state.
function gatewayStatusRecord(gateway) {
    const row = gatewayStatus.get(gateway.id);
    const lease = lastLease(gateway);
    return {
        id: gateway.id, name: gatewayLabel(gateway),
        state: gateway.revoked ? 'unregistered' : gateway.accessPending ? 'enrollment_pending' : !gateway.relayBinding ? 'manual' : 'enrolled',
        enrollment: row.enrollment_event ? { outcome: row.enrollment_event, at: new Date(row.enrollment_at).toISOString(),
            ...(row.enrollment_error ? { error: row.enrollment_error } : {}) } : null,
        lastLeaseAt: lease ? new Date(lease).toISOString() : null,
        connectorOnline: Boolean(lease && Date.now() - lease < reportFreshness),
        tunnel: row.tunnel_up === null || row.tunnel_up === undefined || gateway.revoked || !gateway.relayBinding ? null :
            { up: Boolean(row.tunnel_up), since: new Date(row.tunnel_since).toISOString() }
    };
}

function gatewayStatusDetails(gateway) {
    const row = gatewayStatus.get(gateway.id);
    const lease = lastLease(gateway);
    const enrollmentText = row.enrollment_event ? escape((enrollmentOutcomes[row.enrollment_event] || row.enrollment_event) +
        ' · ' + timestamp(row.enrollment_at) + (row.enrollment_error ? ' · ' + row.enrollment_error : '')) : 'No enrollment recorded';
    const tunnelText = row.tunnel_up === null || row.tunnel_up === undefined || !gateway.relayBinding ? 'Not monitored' :
        (row.tunnel_up ? 'Up' : 'Down') + ' since ' + timestamp(row.tunnel_since) + ' (' + duration(Date.now() - row.tunnel_since) + ')';
    return '<dl class="mapping gateway-status"><dt>Enrollment</dt><dd>' + enrollmentText +
        '</dd><dt>Last lease</dt><dd>' + (lease ? timestamp(lease) + ' (' + elapsed(Date.now() - lease) + ')' : 'None yet') +
        '</dd><dt>Tunnel</dt><dd>' + tunnelText + '</dd></dl>';
}

function tunnelStatus(gateway) {
    if (gateway.revoked || gateway.accessPending || !gateway.relayBinding) return;
    const row = gatewayStatus.get(gateway.id);
    if (row.tunnel_up === null || row.tunnel_up === undefined) return;
    if (row.tunnel_up) return ['Tunnel up', 'ok'];
    const down = Date.now() - row.tunnel_since;
    const delay = alerts.tunnelDownMs();
    return ['Tunnel down ' + duration(down), delay && down >= delay ? 'danger' : 'warn'];
}

function tunnelBadge(gateway) {
    const status = tunnelStatus(gateway);
    return status ? badge(...status) : '';
}

function gatewayLabel(gateway) {
    return gateway.label || gateway.name;
}

function elapsed(milliseconds) {
    const minutes = Math.round(milliseconds / 60000);
    if (minutes < 1) return 'just now';
    if (minutes < 60) return minutes + ' min ago';
    const hours = Math.round(minutes / 60);
    return hours < 48 ? hours + ' h ago' : Math.round(hours / 24) + ' days ago';
}

function connectionStatus(gateway) {
    if (gateway.revoked) return [gateway.relayKeyRemovalPending ? 'Unregistered · key removal pending' : 'Unregistered', 'danger'];
    if (gateway.accessPending) return ['Enrollment pending', 'warn'];
    if (!gateway.relayBinding) return ['Manual tunnel', 'neutral'];
    const seen = lastLease(gateway);
    if (!seen) return ['Waiting for connector', 'neutral'];
    const age = Date.now() - seen;
    return age < reportFreshness ? ['Connector online', 'ok'] : ['Last seen ' + elapsed(age), 'warn'];
}

function connectionBadge(gateway) {
    return badge(...connectionStatus(gateway));
}

function publicAddress(value) {
    return value === null ? 'Unavailable' : escape(value || 'Not reported');
}

// In remote mode the __Host- prefix stops a sibling gateway host from planting portal or gateway cookies.
const cookiePrefix = remoteAccess ? '__Host-' : '';
const sessionCookie = cookiePrefix + 'portal_session';
const loginCookie = cookiePrefix + 'portal_login';
const gatewayCookieName = gateway => cookiePrefix + 'gateway_session_' + gateway.id;
const portalCookiePattern = /^\s*(?:__Host-)?(?:gateway_session_|portal_session=|portal_login=)/i;
const cookie = (req, name) => (req.headers.cookie || '').split(/;\s*/)
    .find(pair => pair.startsWith(name + '='))?.slice(name.length + 1);
// A session must be within its absolute lifetime and idle timeout. Sessions that still need two-step
// verification set up are only usable for the account page.
function sessionAccess(key, allowSetup) {
    if (!sessions.valid(key, allowSetup)) return;
    const user = auth.getAccess(sessions.get(key).username);
    if (user?.enabled) return user;
}
const valid = (key, allowSetup) => Boolean(sessionAccess(key, allowSetup));
const validAdmin = key => sessionAccess(key)?.role === 'admin';
const touch = key => sessions.touch(key);

function operatorAccessTags(user) {
    return portalGroups.effectiveTags(user.username, user.accessTags);
}

function canOpenGateway(gateway, session) {
    if (!gateway || activeGateway(gateway.id) !== gateway) return false;
    try {
        const user = sessionAccess(session);
        if (!user) return false;
        if (user.role === 'admin') return true;
        if (!gateway.accessTags?.length) return false;
        const tags = operatorAccessTags(user);
        return gateway.accessTags.some(tag => tags.includes(tag));
    } catch (error) {
        logError('gateway', error, gateway.id);
        return false;
    }
}

function closeUnauthorizedGatewayConnections(id) {
    const gateway = findGateway(id);
    for (const ws of terminalSessions.get(id) || []) {
        if (!canOpenGateway(gateway, ws.portalSession)) ws.close(1008, 'Gateway access ended');
    }
    webProxies.get(id)?.closeUnauthorizedConnections();
}

function checkActiveGatewayConnections() {
    for (const id of new Set([...terminalSessions.keys(), ...webProxies.keys()])) closeUnauthorizedGatewayConnections(id);
}

function setCookie(res, name, value, sameSite = 'Strict', maxAge = sessionLifetime / 1000) {
    const previous = res.getHeader('Set-Cookie');
    const values = previous === undefined ? [] : [].concat(previous);
    values.push(name + '=' + value + '; Path=/; HttpOnly; SameSite=' + sameSite + (remoteAccess ? '; Secure' : '') +
        '; Max-Age=' + maxAge);
    res.setHeader('Set-Cookie', values);
}
function newSession(res, user, req, extra = {}) {
    const key = sessions.start(user, { source: clientSource(req),
        agent: String(req.headers['user-agent'] || '').slice(0, 120), ...extra });
    setCookie(res, sessionCookie, key);
    return key;
}
// Behind the reverse proxy the client address is the last X-Forwarded-For hop, which the proxy itself appends.
function clientSource(req) {
    if (remoteAccess) {
        const hops = String(req.headers['x-forwarded-for'] || '').split(',').map(value => value.trim()).filter(Boolean);
        const last = hops.at(-1);
        if (last && isIP(last)) return last;
    }
    return req.socket.remoteAddress || 'unknown';
}
function securityHeaders(res) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (remoteAccess) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
}

const brandMark = '<svg class="brand-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' +
    '<path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/>' +
    '<path d="m8.5 12 2.5 2.5 4.5-5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';

const roleNames = { operator: 'Operator', admin: 'Administrator' };

function topbar(user, section) {
    if (!user) return '<header class="topbar"><span class="brand">' + brandMark + 'Gateway Access</span></header>';
    const items = [['gateways', '/', 'Gateways']];
    if (user.role === 'admin') {
        items.push(['enrollment', '/enrollment-settings', 'Enrollment'], ['users', '/users', 'Users'], ['groups', '/groups', 'Groups'],
            ['audit', '/audit', 'Audit log'], ['alerts', '/alerts', 'Alerts']);
    }
    const links = items.map(([key, href, text]) =>
        '<a href="' + href + '"' + (key === section ? ' aria-current="page"' : '') + '>' + text + '</a>').join('');
    return '<header class="topbar"><a class="brand" href="/">' + brandMark + 'Gateway Access</a>' +
        '<nav class="main-nav" aria-label="Main">' + links + '</nav>' +
        '<div class="account"><a href="/password"' + (section === 'account' ? ' aria-current="page"' : '') +
        ' title="Account and password">' + escape(user.username) + ' <span class="role">' + roleNames[user.role] + '</span></a>' +
        '<form method="post" action="/logout"><button class="button ghost small">Sign out</button></form></div></header>';
}

function pageTitle(content) {
    const heading = /<h1[^>]*>([\s\S]*?)<\/h1>/.exec(content)?.[1].replace(/<[^>]*>/g, '').trim();
    return heading && heading !== 'Gateway Access' ? heading + ' · Gateway Access' : 'Gateway Access';
}

// Forms may only submit to the portal, plus the gateway browser origins a page's "Open web UI" buttons redirect to.
function formAction(targets = []) {
    return ["'self'", ...new Set(targets.map(gatewayBrowserOrigin).filter(Boolean))].join(' ');
}

function page(res, content, status = 200, options = {}) {
    securityHeaders(res);
    res.writeHead(status, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' " +
            (remoteAccess ? 'wss://' + portalHost : 'ws://' + portalHost) +
            "; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action " + formAction(options.formTargets),
        'Referrer-Policy': 'same-origin',
        'X-Frame-Options': 'DENY',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()'
    });
    const title = options.title ? escape(options.title) + ' · Gateway Access' : pageTitle(content);
    res.end('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
        '<title>' + title + '</title><link rel="stylesheet" href="/portal.css"><body' + (options.bodyClass ? ' class="' + options.bodyClass + '"' : '') + '>' +
        topbar(res.portalUser, res.portalSection) + '<main' + (options.wide ? ' class="wide"' : '') + '>' + content + '</main></body></html>');
}

// Shared view fragments. Callers escape dynamic values before passing them in.
function pageHead(title, lead = '', actions = '', back = '') {
    return '<div class="page-head"><div>' + (back ? '<a class="back" href="' + back[0] + '">← ' + back[1] + '</a>' : '') +
        '<h1>' + title + '</h1>' + (lead ? '<p class="lead">' + lead + '</p>' : '') + '</div>' +
        (actions ? '<div class="actions">' + actions + '</div>' : '') + '</div>';
}

function notice(message, kind = 'info') {
    if (!message) return '';
    const role = kind === 'error' ? 'alert' : 'status';
    return '<p class="notice notice-' + kind + '" role="' + role + '">' + message + '</p>';
}

function badge(text, kind = 'neutral') {
    return '<span class="badge badge-' + kind + '">' + text + '</span>';
}

function accessTagsField(tags, hint) {
    return '<label class="field">Access tags<input name="accessTags" value="' + escape(tags?.join(', ') || '') +
        '" autocomplete="off" spellcheck="false" placeholder="e.g. london, ops"><span class="hint">' +
        'Separate tags with commas. ' + hint + '</span></label>';
}

function accessTagsText(tags) {
    return tags?.length ? escape(tags.join(', ')) : '<span class="muted">None</span>';
}

function enrollmentTagsText(tags) {
    return tags ? accessTagsText(tags) : '<span class="muted">Not recorded</span>';
}

function enrollmentTabs(active) {
    const tabs = [['settings', '/enrollment-settings', 'Settings'], ['automatic', '/automatic-enrollment', 'Global bundle'],
        ['profiles', '/enrollment-profiles', 'Gateway profiles']];
    if (enrollment) tabs.push(['tokens', '/enrollment-tokens', 'Individual tokens']);
    tabs.push(['bundles', '/enrollment-bundles', 'Bundle files'], ['api', '/api-tokens', 'API tokens']);
    return '<nav class="tabs" aria-label="Enrollment">' + tabs.map(([key, href, text]) =>
        '<a href="' + href + '"' + (key === active ? ' aria-current="page"' : '') + '>' + text + '</a>').join('') + '</nav>';
}

function statusPage(res, title, message, status, actions = '<a class="button" href="/">Return to gateways</a>') {
    return page(res, '<section class="panel narrow"><h1>' + title + '</h1><p>' + message + '</p><div class="actions">' +
        actions + '</div></section>', status);
}

function notFound(res) {
    return statusPage(res, 'Not found', 'This page or gateway does not exist, or it is no longer available.', 404);
}

async function form(req) {
    return new URLSearchParams(await readBody(req));
}

function redirect(res, location) {
    res.writeHead(303, { Location: location, 'Cache-Control': 'no-store' }).end();
}

const assets = new Map([
    ['/portal.css', ['text/css', path.join(projectDirectory, 'portal.css')]],
    ['/terminal.js', ['text/javascript', path.join(__dirname, 'browser', 'terminal.js')]],
    ['/enrollment-token.js', ['text/javascript', path.join(__dirname, 'browser', 'enrollment-token.js')]],
    ['/setup-modal.js', ['text/javascript', path.join(__dirname, 'browser', 'setup-modal.js')]],
    ['/xterm.js', ['text/javascript', require.resolve('@xterm/xterm')]],
    ['/xterm-fit.js', ['text/javascript', require.resolve('@xterm/addon-fit')]],
    ['/xterm.css', ['text/css', path.join(projectDirectory, 'node_modules', '@xterm', 'xterm', 'css', 'xterm.css')]]
]);

async function prepareReenrollment(gateway, secret, expectedHash) {
    if (registrationBusy) return failure(503, 'Another gateway change is in progress. Retry shortly.');
    if (gateway.relayKeyRemovalPending) return failure(409, 'Finish removing the previous relay key first.');
    if (typeof secret !== 'string' || !hexSecret.test(secret)) {
        return failure(400, 'Enter a new 64-character hexadecimal secret.');
    }
    const tokenHash = digest(secret).toString('hex');
    const currentHash = expectedHash || undefined;
    if (tokenHash === gateway.revokedTokenHash || (tokenHash === currentHash && tokenHash !== gateway.resetTokenHash)) {
        return failure(409, 'Use a fresh secret. The previous enrollment token was revoked.');
    }

    registrationBusy = true;
    try {
        try {
            replaceGateway(gateway, {
                revokedTokenHash: gateway.revokedTokenHash ?? currentHash,
                resetTokenHash: tokenHash
            });
        } catch {
            return failure(503, 'Could not prepare gateway re-enrollment. Retry shortly.');
        }
        const updated = await setEnrollmentToken(enrollment, gateway.id, secret, expectedHash);
        if (updated.status !== 204) return updated;
        try {
            registry.remove(gateway.id);
        } catch {
            return failure(503, 'The new token was saved. Submit the same token again to finish preparing re-enrollment.');
        }
        gateways.splice(gateways.indexOf(gateway), 1);
        gatewaysById.delete(gateway.id.toLowerCase());
        addressReports.delete(gateway.id);
        identityWriteFailures.delete(gateway.id);
        return { status: 204 };
    } finally {
        registrationBusy = false;
    }
}

// Permanently deletes an unregistered gateway (after its relay key was removed) or an unused enrollment profile:
// registry record, reserved ports, address, enrollment profile, automatic device binding and status.
async function removeGateway(id, actor) {
    if (registrationBusy) return failure(503, 'Another gateway change is in progress. Retry shortly.');
    const gateway = findGateway(id);
    const profile = store.db.prepare('SELECT id FROM enrollment_profiles WHERE lower(id) = lower(?)').get(String(id));
    if (!gateway && !profile) return failure(404, 'Gateway not found.');
    if (gateway && !gateway.revoked) return failure(409, 'Unregister the gateway before removing it.');
    if (gateway?.relayKeyRemovalPending) return failure(409, 'Finish removing its relay key first (Retry relay key removal).');
    const gatewayId = gateway?.id || profile.id;
    registrationBusy = true;
    try {
        store.db.exec('BEGIN IMMEDIATE');
        try {
            // Reserved ports and the last address are deleted with the gateway (ON DELETE CASCADE).
            store.db.prepare('DELETE FROM gateways WHERE lower(id) = lower(?)').run(gatewayId);
            store.db.prepare('DELETE FROM automatic_enrollment_devices WHERE lower(gateway_id) = lower(?)').run(gatewayId);
            store.db.prepare('DELETE FROM enrollment_profiles WHERE lower(id) = lower(?)').run(gatewayId);
            store.db.prepare('DELETE FROM gateway_status WHERE lower(id) = lower(?)').run(gatewayId);
            store.db.exec('COMMIT');
        } catch (error) {
            store.db.exec('ROLLBACK');
            logError('gateway', error, gatewayId);
            return failure(503, 'Could not remove the gateway. Retry shortly.');
        }
        if (gateway) {
            disconnectGateway(gateway);
            gateways.splice(gateways.indexOf(gateway), 1);
            gatewaysById.delete(gateway.id.toLowerCase());
            addressReports.delete(gateway.id);
            identityWriteFailures.delete(gateway.id);
            leaseSeen.delete(gateway.id);
        }
        if (profile) enrollment?.profiles.delete(profile.id);
        gatewayStatus.remove(gatewayId);
        logEvent('gateway_removed', gatewayId, actor);
        return { status: 204 };
    } finally {
        registrationBusy = false;
    }
}

async function removeGatewayPage(req, res, url, id, current) {
    const gateway = findGateway(id);
    const profile = !gateway && enrollment?.profiles.get(id);
    if (!gateway && !profile) return notFound(res);
    const from = url.searchParams.get('from') === 'tokens' ? ['/enrollment-tokens', 'Individual tokens'] :
        gateway ? ['/gateway?id=' + encodeURIComponent(gateway.id), 'Gateway'] : ['/', 'Gateways'];
    const name = gateway ? gatewayLabel(gateway) : profile.settings.name || id;
    if (req.method === 'GET') {
        const blocked = gateway && !gateway.revoked ? 'Unregister this gateway first.' :
            gateway?.relayKeyRemovalPending ? 'Its relay key is not removed yet. Retry the relay key removal first.' : '';
        return page(res, pageHead('Remove gateway', escape(name) + ' · <code>' + escape(gateway?.id || id) + '</code>', '', from) +
            '<section class="panel narrow">' + (blocked ? notice(blocked, 'warn') + '<a class="button ghost" href="' + from[0] + '">Back</a>' :
                '<p>Removing permanently deletes:</p><ul><li>the gateway record and its reserved ports,</li>' +
                '<li>its enrollment profile and token,</li><li>its automatic enrollment device binding and status.</li></ul>' +
                notice('The ID becomes free. A device with a valid bundle can enroll again as a new gateway.', 'warn') +
                '<form method="post" action="/gateway-remove?' + escape(new URLSearchParams({ id: gateway?.id || id, from: url.searchParams.get('from') || '' })) +
                '" class="actions"><button class="button danger">Remove gateway</button><a class="button ghost" href="' + escape(from[0]) +
                '">Cancel</a></form>') + '</section>', blocked ? 409 : 200);
    }
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    const result = await removeGateway(gateway?.id || id, current.username);
    if (result.status !== 204) return statusPage(res, 'Gateway not removed', escape(result.error), result.status);
    return redirect(res, url.searchParams.get('from') === 'tokens' ? '/enrollment-tokens' : '/');
}

// Unregisters (when offline) and removes every older registration of a gateway's device. Returns [id, result] pairs.
async function cleanupOlderRegistrations(gateway, actor) {
    const outcomes = [];
    for (const entry of olderRegistrations(gateway)) {
        if (!entry.revoked && !gatewayOffline(entry.id)) {
            outcomes.push([entry.id, 'Skipped: still connected']);
            continue;
        }
        if (!entry.revoked || entry.relayKeyRemovalPending) {
            const unregistered = await unregisterGateway(entry.id, actor);
            if (unregistered.status !== 204) {
                outcomes.push([entry.id, unregistered.error]);
                continue;
            }
        }
        const removed = await removeGateway(entry.id, actor);
        outcomes.push([entry.id, removed.status === 204 ? 'Removed' : removed.error]);
    }
    return outcomes;
}

// Unregisters (when still active but offline) and removes the older registrations of a re-enrolled device.
async function cleanupGatewayPage(req, res, id, current) {
    const gateway = findGateway(id);
    if (!gateway) return notFound(res);
    const older = olderRegistrations(gateway);
    const back = ['/gateway?id=' + encodeURIComponent(gateway.id), 'Gateway'];
    const plan = entry => entry.revoked ? (entry.relayKeyRemovalPending ? 'Retry relay key removal, then remove' : 'Remove') :
        gatewayOffline(entry.id) ? 'Unregister (remove relay key), then remove' : 'Skip: still connected';
    if (req.method === 'GET') {
        const rows = older.map(entry => '<tr><td>' + escape(gatewayLabel(entry)) + '</td><td><code>' + escape(entry.id) +
            '</code></td><td><div class="badges">' + connectionBadge(entry) + '</div></td><td>' + escape(plan(entry)) + '</td></tr>').join('');
        return page(res, pageHead('Clean up older registrations', escape(gatewayLabel(gateway)) + ' · <code>' + escape(gateway.id) +
            '</code> is the current registration of this device.', '', back) +
            (older.length ? '<div class="table-wrap"><table><thead><tr><th>Label</th><th>ID</th><th>Status</th><th>Action</th></tr></thead><tbody>' +
                rows + '</tbody></table></div><section class="panel narrow">' +
                notice('Removed registrations are deleted permanently with their profiles and reserved ports.', 'warn') +
                '<form method="post" action="/gateway-cleanup?id=' + encodeURIComponent(gateway.id) + '" class="actions">' +
                '<button class="button danger">Clean up</button><a class="button ghost" href="' + escape(back[0]) + '">Cancel</a></form></section>' :
                '<section class="panel empty"><p>No older registrations to clean up.</p></section>'));
    }
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    const outcomes = await cleanupOlderRegistrations(gateway, current.username);
    if (outcomes.every(([, result]) => result === 'Removed')) {
        return redirect(res, '/gateway?' + new URLSearchParams({ id: gateway.id, cleaned: '1' }));
    }
    return page(res, pageHead('Clean up older registrations', escape(gatewayLabel(gateway)), '', back) +
        '<div class="table-wrap"><table><thead><tr><th>ID</th><th>Result</th></tr></thead><tbody>' +
        outcomes.map(([entryId, result]) => '<tr><td><code>' + escape(entryId) + '</code></td><td>' +
            (result === 'Removed' ? badge('Removed', 'ok') : escape(result)) + '</td></tr>').join('') + '</tbody></table></div>');
}

const bundleDirectory = path.join(store.directory, 'enrollments');
const bundleLocations = { data: bundleDirectory, legacy: projectDirectory };

function ensureBundleDirectory() {
    fs.mkdirSync(bundleDirectory, { recursive: true, mode: 0o700 });
}

function bundleActions(filename) {
    const hidden = '<input type="hidden" name="location" value="data"><input type="hidden" name="filename" value="' + escape(filename) + '">';
    return '<div class="actions"><form method="post" action="/enrollment-bundles">' + hidden +
        '<button name="action" value="download" class="button small">Download bundle</button></form>' +
        '<form method="post" action="/enrollment-bundles">' + hidden +
        '<button name="action" value="delete" class="button ghost small">Delete from server</button></form></div>';
}

function enrollmentBundleDefaults(id) {
    return { filename: id + '-enroll.sh', origin: '' };
}

function enrollmentTokenForm(res, id, profile, error = '', status = 200, bundle = enrollmentBundleDefaults(id)) {
    const gateway = findEnrollmentGateway(id);
    const revoked = gateway?.revoked;
    const action = revoked ? 'Prepare re-enrollment' : profile.tokenHash ? 'Replace enrollment token' : 'Set enrollment token';
    const tagSettings = (gateway ? '/gateway' : '/enrollment-profiles') + '?id=' + encodeURIComponent(id);
    let confirmation = '';
    const back = ['/enrollment-tokens', 'Individual tokens'];
    if (revoked) {
        if (gateway.relayKeyRemovalPending) {
            return page(res, pageHead('Relay key removal pending', '', '', back) + '<section class="panel">' +
                notice('Finish removing the previous relay key before re-enrolling this gateway.', 'warn') +
                '<a class="button" href="/unregister?id=' + encodeURIComponent(id) + '">Retry relay key removal</a></section>', 409);
        }
        confirmation = notice('This gateway was unregistered. Use a fresh secret, then transfer and run the updated gateway bundle.', 'warn') +
            '<label class="check"><input type="checkbox" name="replace" value="yes" required> I understand — prepare re-enrollment</label>';
    } else if (profile.tokenHash) {
        confirmation = notice('Connectors using the previous token disconnect on their next lease check. Transfer and run the updated bundle afterwards.', 'warn') +
            '<label class="check"><input type="checkbox" name="replace" value="yes" required> I understand — replace the current token</label>';
    }
    return page(res, pageHead(action, escape(gateway ? gatewayLabel(gateway) : profile.settings.name || id) + ' · <code>' + escape(id) + '</code>', '', back) +
        notice(escape(error), 'error') +
        '<form method="post" action="/enrollment-tokens?id=' + encodeURIComponent(id) + '" class="stack">' +
        '<section class="panel"><h2><span class="step">1</span>Gateway secret</h2>' +
        '<label class="field wide">Secret<input id="enrollment-secret" type="password" name="secret" autocomplete="new-password" pattern="[0-9A-Fa-f]{64}" ' +
        'minlength="64" maxlength="64" aria-describedby="secret-format" spellcheck="false" required>' +
        '<span class="hint" id="secret-format">Exactly 64 hexadecimal characters. Generate one here, or paste your own.</span></label>' +
        '<div class="actions"><button type="button" class="button secondary" id="generate-enrollment-secret">Generate</button>' +
        '<button type="button" class="button secondary" id="copy-enrollment-secret" disabled>Copy secret</button>' +
        '<span id="enrollment-secret-status" class="hint" role="status"></span></div></section>' +
        '<section class="panel"><h2><span class="step">2</span>Bundle</h2><div class="form-grid">' +
        '<label class="field">Bundle filename<input name="bundleFilename" value="' + escape(bundle.filename) +
        '" maxlength="100" aria-describedby="bundle-filename-hint" spellcheck="false" required>' +
        '<span class="hint" id="bundle-filename-hint">Saved on the portal server in <code>data/enrollments</code>. Must end in <code>-enroll.sh</code>.</span></label>' +
        '<label class="field">Enrollment HTTPS URL<input name="bundleOrigin" type="url" value="' + escape(bundle.origin) +
        '" placeholder="https://portal.example.net:' + defaultEnrollmentPort + '" maxlength="300" aria-describedby="bundle-origin-hint">' +
        '<span class="hint" id="bundle-origin-hint">Optional. Leave blank to reuse the existing bundle URL or the listener address.</span></label>' +
        '</div><dl class="mapping"><dt>Access tags</dt><dd>' + accessTagsText(gateway ? gateway.accessTags : profile.settings.accessTags) +
        ' <a href="' + tagSettings + '">Edit access tags</a></dd></dl></section>' +
        '<section class="panel"><h2><span class="step">3</span>Save</h2>' + confirmation +
        '<div class="actions"><button>' + action + '</button><a class="button ghost" href="/enrollment-tokens">Cancel</a></div></section>' +
        '</form><script src="/enrollment-token.js" defer></script>', status);
}

async function enrollmentTokenPage(req, res, url, current) {
    if (!enrollment) return res.writeHead(404).end();
    const id = url.searchParams.get('id');
    if (id !== null) {
        const profile = enrollment.profiles.get(id);
        if (!profile) return res.writeHead(404).end();
        const row = enrollment.tokenLookup.get(id);
        if (!row) return res.writeHead(404).end();
        profile.tokenHash = row.token_hash ? Buffer.from(row.token_hash, 'hex') : undefined;
        if (req.method === 'GET') return enrollmentTokenForm(res, id, profile);
        if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
        const fields = await form(req);
        if (!validAdmin(current.key)) return res.writeHead(403).end();
        const defaults = enrollmentBundleDefaults(id);
        const bundle = {
            filename: fields.get('bundleFilename') ?? defaults.filename,
            origin: fields.get('bundleOrigin') ?? defaults.origin
        };
        const secret = fields.get('secret');
        const gateway = findEnrollmentGateway(id);
        const showError = (error, status) => enrollmentTokenForm(res, id, profile, error, status, bundle);
        if ((profile.tokenHash || gateway?.revoked) && fields.get('replace') !== 'yes') {
            return showError('Confirm the gateway token change first.', 409);
        }
        if (typeof secret !== 'string' || !hexSecret.test(secret)) {
            return showError('Enter a secret with exactly 64 hexadecimal characters.', 400);
        }
        if (tokenBundleUpdatePending) return showError('Another enrollment bundle is being saved. Try again.', 503);

        const expectedHash = profile.tokenHash?.toString('hex') || null;
        tokenBundleUpdatePending = true;
        let prepared;
        try {
            try {
                ensureBundleDirectory();
                prepared = await prepareEnrollmentBundle(enrollment, id, secret, bundle.filename, bundle.origin, bundleDirectory);
            } catch (error) {
                return showError(error.status ? error.message : 'Could not prepare the enrollment bundle. Check the output file and permissions.',
                    error.status || 503);
            }
            if (!validAdmin(current.key)) return res.writeHead(403).end();
            const result = gateway?.revoked ? await prepareReenrollment(gateway, secret, expectedHash) :
                await setEnrollmentToken(enrollment, id, secret, expectedHash);
            if (result.status !== 204) return showError(result.error, result.status);
            logEvent(gateway?.revoked ? 'gateway_reenrollment_prepared' : 'enrollment_token_set', id, current.username);
            try {
                await prepared.save();
            } catch {
                return showError('The token was saved, but the bundle could not be written. Check the file and permissions, then submit the same token again.', 503);
            }
            return redirect(res, '/enrollment-tokens?' + new URLSearchParams({ saved: id, bundle: prepared.filename }));
        } finally {
            try {
                await prepared?.dispose();
            } catch {
                console.warn('Could not remove a staged enrollment bundle.');
            } finally {
                tokenBundleUpdatePending = false;
            }
        }
    }
    if (req.method !== 'GET') return res.writeHead(405, { Allow: 'GET' }).end();
    const saved = url.searchParams.get('saved');
    const savedBundle = url.searchParams.get('bundle');
    const status = saved && enrollment.tokenLookup.get(saved)?.token_hash && savedBundle ?
        notice('Enrollment token saved for <strong>' + escape(saved) + '</strong>. Bundle written to <code>data/enrollments/' +
        escape(savedBundle) + '</code>. Download it, transfer it to the gateway over a trusted channel, then delete it from the server.', 'success') +
        (bundleFilename.test(savedBundle) ? bundleActions(savedBundle) : '') : '';
    const pageNumber = paginationPage(url);
    const rows = store.db.prepare('SELECT id, token_hash FROM enrollment_profiles ORDER BY id LIMIT 51 OFFSET ?').all(pageNumber * 50);
    const tableRows = rows.slice(0, 50).map(row => {
        const gatewayId = row.id;
        const profile = enrollment.profiles.get(gatewayId);
        if (!profile) return '';
        profile.tokenHash = row.token_hash ? Buffer.from(row.token_hash, 'hex') : undefined;
        const gateway = findEnrollmentGateway(gatewayId);
        const revoked = gateway?.revoked;
        const state = revoked ? badge('Unregistered', 'danger') : profile.tokenHash ? badge('Token set', 'ok') : badge('Token needed', 'warn');
        const action = revoked ? 'Prepare re-enrollment' : profile.tokenHash ? 'Replace token' : 'Set token';
        const remove = revoked && !gateway.relayKeyRemovalPending ? ' <a class="button danger-ghost small" href="/gateway-remove?' +
            escape(new URLSearchParams({ id: gateway.id, from: 'tokens' })) + '">Remove</a>' : '';
        return '<tr><td>' + escape(gateway ? gatewayLabel(gateway) : profile.settings.name || gatewayId) + '</td><td><code>' +
            escape(gatewayId) + '</code></td><td>' + state + '</td><td class="row-actions"><a class="button small' +
            (profile.tokenHash && !revoked ? ' secondary' : '') + '" href="/enrollment-tokens?id=' + encodeURIComponent(gatewayId) +
            '">' + action + '</a>' + remove + '</td></tr>';
    }).join('');
    const navigation = (pageNumber ? '<a class="button ghost small" href="/enrollment-tokens?page=' + (pageNumber - 1) + '">← Previous</a> ' : '') +
        (rows.length > 50 ? '<a class="button ghost small" href="/enrollment-tokens?page=' + (pageNumber + 1) + '">Next →</a>' : '');
    return page(res, pageHead('Enrollment', 'Individual scripts with a separate secret for each gateway profile.') +
        enrollmentTabs('tokens') + status +
        (tableRows ? '<div class="table-wrap"><table><thead><tr><th>Gateway</th><th>ID</th><th>Token</th><th><span class="sr-only">Action</span></th></tr></thead><tbody>' +
            tableRows + '</tbody></table></div>' :
            '<section class="panel empty"><p>No gateway profiles yet.</p><a class="button" href="/enrollment-profiles">Create a gateway profile</a></section>') +
        (navigation ? '<nav class="pagination" aria-label="Profile pages">' + navigation + '</nav>' : ''));
}

function gatewayCertificatePage(res, gateway, webHost, certificate, error = '', status = 200, automatic = false) {
    const details = certificate ? '<dl class="mapping"><dt>Subject</dt><dd>' + escape(certificate.subject) +
        '</dd><dt>Alternative names</dt><dd>' + escape(certificate.subjectAltName || 'None') +
        '</dd><dt>Valid until</dt><dd>' + escape(certificate.validTo) +
        '</dd><dt>Tunnel SHA-256 fingerprint</dt><dd><code>' + escape(certificate.fingerprint256) + '</code></dd></dl>' : '';
    const report = gateway.webCertificateFingerprint ?
        '<dl class="mapping"><dt>Gateway-reported fingerprint</dt><dd><code>' + escape(gateway.webCertificateFingerprint) + '</code></dd></dl>' : '';
    const heading = pageHead('HTTPS certificate', escape(gatewayLabel(gateway)) + ' · <code>' + escape(gateway.id) + '</code>', '', ['/', 'Gateways']) +
        notice(escape(error), 'error') +
        (certificate || report ? '<section class="panel"><h2>Certificate on the live tunnel</h2>' + details + report + '</section>' : '');
    if (automatic) {
        const ready = enrolledWebTrustIsCurrent(gateway) && certificate && gateway.webPin.equals(digest(certificate.raw));
        return page(res, heading + '<section class="panel"><h2>Trust status</h2>' + (ready ?
            notice('Trusted through gateway enrollment: the live certificate matches the enrolled fingerprint.', 'success') +
                (gatewayBrowserOrigin(gateway) ? '<form method="post" action="/web?id=' + encodeURIComponent(gateway.id) +
                    '" target="_blank" rel="noopener"><button>Open web UI</button></form>' : '') :
            notice('Waiting for the enrolled certificate to match the certificate on the live tunnel.', 'warn')) + '</section>', status,
            { formTargets: [gateway] });
    }
    return page(res, heading +
        '<section class="panel"><h2>Trust this certificate manually</h2>' +
        '<ol class="steps"><li>On the gateway, from a trusted console, read the fingerprint:' +
        '<pre><code>openssl s_client -connect 127.0.0.1:' + gatewayHttpsPort(gateway) +
        ' &lt;/dev/null 2&gt;/dev/null | openssl x509 -noout -fingerprint -sha256</code></pre></li>' +
        '<li>Compare it with the tunnel fingerprint above, then enter it below.</li></ol>' +
        '<form method="post" action="/web-certificate?id=' + encodeURIComponent(gateway.id) + '"><div class="form-grid">' +
        '<label class="field">Hostname or IPv4 address on the certificate<input name="webHost" value="' + escape(webHost) + '" maxlength="253" spellcheck="false" required></label>' +
        '<label class="field">Verified SHA-256 fingerprint<input name="fingerprint" maxlength="95" spellcheck="false" placeholder="AB:CD:…" required></label>' +
        '</div><div class="actions"><button>Trust certificate</button><a class="button ghost" href="/">Cancel</a></div></form></section>', status);
}

async function manageGatewayCertificate(req, res, gateway, session) {
    if (!gateway) return res.writeHead(404).end();
    if (req.method !== 'GET' && req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const currentHost = gateway.webTrustedHost || gateway.webHost;
    const fields = req.method === 'POST' ? await form(req) : null;
    if (fields && !validAdmin(session)) return res.writeHead(403).end();
    const webHost = fields ? (fields.get('webHost') || '').trim().toLowerCase() : currentHost;
    const fingerprint = fields?.get('fingerprint')?.trim() || '';
    if (fields && (!hostname(webHost) || !/^(?:[a-f0-9]{64}|(?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/i.test(fingerprint))) {
        return gatewayCertificatePage(res, gateway, webHost, null,
            'Enter a certificate hostname and a SHA-256 fingerprint of 64 hex characters, with optional byte separators.', 400);
    }
    const automatic = !fields && usesEnrollmentWebTrust(gateway);
    let certificate;
    try {
        certificate = await probeGatewayCertificate({ ...gateway, webHost });
    } catch (error) {
        return gatewayCertificatePage(res, gateway, webHost, null, error.message, 502, automatic);
    }
    if (!fields) {
        if (automatic) await ensureEnrollmentWebTrust(gateway, certificate);
        return gatewayCertificatePage(res, gateway, webHost, certificate, '', 200, automatic);
    }

    const fingerprintBytes = Buffer.from(fingerprint.replaceAll(':', ''), 'hex');
    const pin = digest(certificate.raw);
    if (!timingSafeEqual(fingerprintBytes, pin)) {
        return gatewayCertificatePage(res, gateway, webHost, certificate,
            'The verified fingerprint does not match the certificate presented through the tunnel.', 409);
    }
    let pem;
    try {
        pem = certificateForGateway(certificate, webHost);
    } catch (error) {
        return gatewayCertificatePage(res, gateway, webHost, certificate, error.message, 400);
    }
    if (registrationBusy || activeGateway(gateway.id) !== gateway || !validAdmin(session)) {
        return gatewayCertificatePage(res, gateway, webHost, certificate, 'Gateway enrollment changed. Try again.', 409);
    }
    try {
        replaceGateway(gateway, { webTrustedCertificate: pem, webTrustedHost: webHost, webCertificateTrust: 'manual' });
    } catch {
        return gatewayCertificatePage(res, gateway, webHost, certificate, 'Could not save the trusted certificate.', 503);
    }
    gateway.ca = pem;
    gateway.webPin = pin;
    gateway.caUnavailable = false;
    webProxies.get(gateway.id)?.refreshAgent();
    return redirect(res, '/');
}

function updateGatewaySettings(gateway, { label, accessTags }, actor) {
    const changes = {};
    if (label !== undefined) {
        if (typeof label !== 'string' || !(label = label.trim()) || label.length > 120 || /[\u0000-\u001f\u007f]/.test(label)) {
            return failure(400, 'Enter a gateway label between 1 and 120 characters.');
        }
        if (label !== gatewayLabel(gateway)) changes.label = label === gateway.name ? undefined : label;
    }
    try {
        if (accessTags !== undefined) changes.accessTags = normalizeAccessTags(accessTags);
        if (Object.keys(changes).length) replaceGateway(gateway, changes);
    } catch (error) {
        if (error instanceof HttpError) return failure(error.status, error.message);
        return failure(503, 'Could not save the gateway settings. Try again.');
    }
    if (label !== undefined && actor) logEvent('gateway_label_changed', gateway.id, actor, { detail: gatewayLabel(gateway) });
    if (changes.accessTags !== undefined) {
        closeUnauthorizedGatewayConnections(gateway.id);
        logEvent('gateway_access_tags_changed', gateway.id, actor);
    }
    return { status: 204 };
}

function applyEnrollmentBundleTags(id, tags) {
    const gateway = findEnrollmentGateway(id);
    if (gateway?.revoked) return failure(410, 'This gateway was unregistered.');
    if (!gateway?.relayBinding || gateway.enrollmentPending || gateway.accessPending ||
        !automaticEnrollmentDevice.get(id, gateway.tunnelPublicKey ?? null)) {
        return failure(404, 'No active automatic enrollment for this gateway.');
    }
    const currentTags = gateway.accessTags ?? [];
    const accessTags = changeAccessTags(currentTags, tags, true);
    if (accessTags.length === currentTags.length) return { status: 204 };
    return updateGatewaySettings(gateway, { accessTags }, 'gateway-connector');
}

function accessTagsFromForm(fields) {
    const value = fields.get('accessTags');
    return value === null ? undefined : value.split(',').map(tag => tag.trim()).filter(Boolean);
}

async function saveGatewayLabel(req, res, gateway, session) {
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'POST' }).end();
    if (!gateway || gateway.revoked) return res.writeHead(404).end();
    const label = (await form(req)).get('label') || '';
    if (!validAdmin(session)) return res.writeHead(403).end();
    if (findGateway(gateway.id) !== gateway || gateway.revoked) return res.writeHead(404).end();

    const back = '/gateway?' + new URLSearchParams({ id: gateway.id });
    const result = updateGatewaySettings(gateway, { label });
    if (result.status !== 204) {
        return statusPage(res, 'Gateway label not saved', result.error, result.status,
            '<a class="button" href="' + escape(back) + '">Return to gateway details</a>');
    }
    return redirect(res, back);
}

async function saveGatewayAccessTags(req, res, gateway, current) {
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'POST' }).end();
    if (!gateway) return notFound(res);
    const accessTags = accessTagsFromForm(await form(req));
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    if (findGateway(gateway.id) !== gateway) return notFound(res);
    if (accessTags === undefined) return gatewayManagePage(res, gateway, 'Enter access tags, or leave the field blank to clear them.', 400);
    const result = updateGatewaySettings(gateway, { accessTags }, current.username);
    if (result.status !== 204) return gatewayManagePage(res, gateway, result.error, result.status);
    return redirect(res, '/gateway?' + new URLSearchParams({ id: gateway.id, tagsSaved: '1' }));
}

function addressCell(value) {
    return value ? escape(value) : '<span class="muted">' + (value === null ? 'Unavailable' : '—') + '</span>';
}

function publicIpIsCurrent(address, observedAt) {
    const now = Date.now();
    return Boolean(address && validPublicIpObservationTime(observedAt, now) && now - observedAt < publicIpFreshness);
}

function publicAddressCell(address, observedAt) {
    return addressCell(address) + (address && !publicIpIsCurrent(address, observedAt) ?
        ' <span class="muted">(last known)</span>' : '');
}

function interfaceAddress(gateway) {
    const report = addressReports.get(gateway.id);
    if (!report) return '<span class="muted">—</span>';
    return escape(report.ip) + (Date.now() - report.receivedAt < reportFreshness ? '' : ' <span class="muted">(last known)</span>');
}

// Registrations of the same device: same SSH host key and the same base ID (automatic IDs get "-<hash>" suffixes
// when a device enrolled again). Gateways cloned from one image keep different IDs, so they never match.
const baseId = id => id.toLowerCase().replace(/-[0-9a-f]{8}(?:-\d+)?$/, '');

function deviceGroups() {
    const groups = new Map();
    for (const gateway of gateways) {
        const key = gateway.sshFingerprint + ' ' + baseId(gateway.id);
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(gateway);
    }
    return groups;
}

// The registration to keep: active before unregistered, then the most recent lease, then the latest enrollment.
function currentRegistration(group) {
    const rank = gateway => [gateway.revoked ? 0 : 1, lastLease(gateway) || 0, gatewayStatus.get(gateway.id).enrollment_at || 0];
    return group.reduce((best, gateway) => {
        const [a, b] = [rank(gateway), rank(best)];
        for (let index = 0; index < a.length; index++) if (a[index] !== b[index]) return a[index] > b[index] ? gateway : best;
        return best;
    });
}

function olderRegistrations(gateway, groups = deviceGroups()) {
    const group = groups.get(gateway.sshFingerprint + ' ' + baseId(gateway.id)) || [];
    if (group.length < 2 || currentRegistration(group) !== gateway) return [];
    return group.filter(entry => entry !== gateway);
}

const connectorStatusPath = 'M8 3v5m8-5v5M5 8h14M7 8v5a5 5 0 0 0 10 0V8m-5 10v3';
const tunnelStatusPath = 'M3 19v-8a9 9 0 0 1 18 0v8M7 19v-8a5 5 0 0 1 10 0v8M2 19h20';

function gatewayStatusIcon(iconPath, [message, kind]) {
    const label = escape(message);
    return '<span class="badge badge-' + kind + ' gateway-status-icon" role="img" title="' + label + '" aria-label="' + label + '">' +
        '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="' + iconPath +
        '" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>';
}

function gatewayRow(gateway, isAdmin, older) {
    const id = encodeURIComponent(gateway.id);
    const label = escape(gatewayLabel(gateway));
    const name = isAdmin ? '<a href="/gateway?id=' + id + '" title="Manage ' + escape(gateway.id) + '">' + label + '</a>' :
        '<span title="' + escape(gateway.id) + '">' + label + '</span>';
    const available = !gateway.revoked && !gateway.accessPending;
    const cleanup = isAdmin && older.length ? '<a class="gateway-cleanup-link" href="/gateway-cleanup?id=' + id + '">Clean up ' +
        older.length + ' older</a>' : '';
    const none = '<span class="muted">—</span>';
    const connector = gatewayStatusIcon(connectorStatusPath, connectionStatus(gateway));
    const tunnel = gatewayStatusIcon(tunnelStatusPath, tunnelStatus(gateway) ?? ['Tunnel status unavailable', 'neutral']);
    return '<tr><td class="gateway-status"><div class="gateway-status-icons">' + connector + tunnel + '</div></td>' +
        '<td class="gateway-label">' + name + cleanup + '</td>' +
        '<td>' + addressCell(gateway.hostname) + '</td><td>' + publicAddressCell(gateway.publicIpv4, gateway.publicIpv4ObservedAt) + '</td>' +
        '<td>' + publicAddressCell(gateway.publicIpv6, gateway.publicIpv6ObservedAt) + '</td><td>' + interfaceAddress(gateway) + '</td>' +
        '<td>' + (available && gatewayBrowserOrigin(gateway) ? '<form method="post" action="/web?id=' + id + '" target="_blank" rel="noopener">' +
            '<button class="button small">Open web UI</button></form>' : none) + '</td>' +
        '<td>' + (available ? '<a class="button secondary small" target="_blank" rel="noopener" href="/ssh?id=' + id + '">Open SSH</a>' : none) +
        '</td></tr>';
}

function gatewayTable(entries, isAdmin) {
    const groups = isAdmin ? deviceGroups() : undefined;
    return '<div class="table-wrap"><table class="gateway-table"><thead><tr><th>Status</th><th>Label</th><th>Hostname</th>' +
        '<th>Public IPv4</th><th>Public IPv6</th><th>Interface IP</th><th>Web UI</th><th>SSH</th></tr></thead><tbody>' +
        entries.map(gateway => gatewayRow(gateway, isAdmin, isAdmin ? olderRegistrations(gateway, groups) : [])).join('') +
        '</tbody></table></div>';
}

function gatewayManagePage(res, gateway, message = '', status = 200) {
    const id = encodeURIComponent(gateway.id);
    const older = olderRegistrations(gateway);
    const available = !gateway.revoked && !gateway.accessPending;
    const webAvailable = available && gatewayBrowserOrigin(gateway);
    const profile = enrollment?.profiles.has(gateway.id);
    const actions = gateway.revoked ? (gateway.relayKeyRemovalPending ?
        '<a class="button" href="/unregister?id=' + id + '">Retry relay key removal</a>' :
        (profile ? '<a class="button secondary" href="/enrollment-tokens?id=' + id + '">Prepare re-enrollment</a>' : '') +
        '<a class="button danger" href="/gateway-remove?id=' + id + '">Remove…</a>') :
        (webAvailable ? '<form method="post" action="/web?id=' + id + '" target="_blank" rel="noopener"><button>Open web UI</button></form>' : '') +
        (available ? '<a class="button secondary" target="_blank" rel="noopener" href="/ssh?id=' + id + '">Open SSH</a>' +
            '<a class="button ghost" href="/web-certificate?id=' + id + '">HTTPS certificate</a>' : '') +
        '<a class="button danger-ghost" href="/unregister?id=' + id + '">Unregister…</a>';
    return page(res, pageHead(escape(gatewayLabel(gateway)), '<code>' + escape(gateway.id) + '</code>',
        '<div class="badges">' + connectionBadge(gateway) + tunnelBadge(gateway) + '</div>', ['/', 'Gateways']) +
        notice(escape(message), status >= 400 ? 'error' : 'success') +
        (older.length ? notice('This device has ' + older.length + ' older registration' + (older.length > 1 ? 's' : '') +
            ' from earlier enrollments. <a href="/gateway-cleanup?id=' + id + '">Clean them up</a>.', 'warn') : '') +
        '<section class="panel"><h2>Status</h2>' + gatewayStatusDetails(gateway) + '</section>' +
        '<section class="panel"><h2>Actions</h2>' + (available && !webAvailable ?
            notice('Configure an isolated hostname to enable remote web access for this gateway.', 'warn') : '') +
        '<div class="actions">' + actions + '</div></section>' +
        (gateway.revoked ? '' : '<section class="panel"><h2>Display label</h2><form method="post" action="/gateway-label?id=' + id +
            '" class="inline-form"><label class="field">Display label<input name="label" value="' + escape(gatewayLabel(gateway)) +
            '" maxlength="120" required></label><button class="button secondary">Save label</button></form></section>') +
        '<section class="panel"><h2>Gateway access</h2><dl class="mapping"><dt>Enrollment tags</dt><dd>' +
        enrollmentTagsText(gateway.enrollmentTags) + '</dd></dl><form method="post" action="/gateway-access-tags?id=' + id +
        '" class="inline-form">' + accessTagsField(gateway.accessTags, 'Operators need at least one matching tag to access this gateway.') +
        '<button class="button secondary">Save access tags</button></form></section>',
    status, { formTargets: webAvailable ? [gateway] : [] });
}

function setupPage(res, message = '', status = 200) {
    return page(res, '<section class="auth-card"><h1>Gateway Access</h1><p class="lead">First-time setup</p>' +
        '<noscript><p>JavaScript is required for initial setup.</p></noscript></section>' +
        '<dialog id="initial-setup" aria-labelledby="setup-title">' +
        '<h2 id="setup-title">Create the administrator password</h2>' +
        '<p>Enter the one-time setup token from <code>' + escape(path.relative(projectDirectory, setupTokenFile) || setupTokenFile) +
        '</code> on the portal server. The file is readable only by the portal account and is deleted after setup. You will then sign in as <code>admin</code>.</p>' +
        notice(escape(message), 'error') +
        '<form method="post" action="/setup"><label class="field">Setup token<input name="token" autocomplete="off" spellcheck="false" required></label>' +
        '<label class="field">New password<input type="password" name="password" minlength="12" maxlength="1024" autocomplete="new-password" required>' +
        '<span class="hint">At least 12 characters.</span></label>' +
        '<label class="field">Confirm password<input type="password" name="confirmation" minlength="12" maxlength="1024" autocomplete="new-password" required></label>' +
        '<button class="block">Create administrator</button></form></dialog><script src="/setup-modal.js" defer></script>', status,
        { title: 'Setup', bodyClass: 'auth' });
}

const setupTokenFile = path.join(store.directory, 'setup-token.txt');

async function writeSetupTokenFile() {
    fs.rmSync(setupTokenFile, { force: true });
    await writePrivateFile(setupTokenFile, Buffer.from(auth.setupToken + '\n'));
}

function removeSetupTokenFile() {
    try {
        fs.rmSync(setupTokenFile, { force: true });
    } catch {
        console.warn('Delete ' + setupTokenFile + ' manually; initial setup is complete.');
    }
}

const userActions = ['create', 'reset', 'reset-mfa', 'signout', 'role', 'access-tags', 'add-access-tags',
    'remove-access-tags', 'enable', 'disable', 'delete'];

// Shared by the Users page and the management API. actor is the administrator's username or an API token's audit name;
// administrators manage their own account on the Account page, so actions on actor itself are refused.
async function portalUserAction(action, username, { password, role, accessTags } = {}, actor, authorized = () => true) {
    let result;
    if (action === 'add-access-tags' || action === 'remove-access-tags') {
        const user = auth.getUser(normalizeUsername(username));
        if (!user) return failure(404, 'User not found.');
        accessTags = changeAccessTags(user.accessTags, accessTags, action === 'add-access-tags');
        action = 'access-tags';
    }
    if (action === 'create') result = await auth.createUser(username, password, role, authorized, accessTags);
    else if (action === 'reset') result = await auth.resetPassword(username, password, authorized);
    else if (action === 'reset-mfa' || action === 'signout') {
        const target = normalizeUsername(username);
        if (!target || !auth.getUser(target)) result = { status: 404, error: 'User not found.' };
        else if (target === actor) result = { status: 409, error: 'Manage your own account on the Account page.' };
        else result = action === 'reset-mfa' ? auth.disableMfa(target) : { status: 204, username: target };
    } else result = auth.changeUser(username, actor, action, role, accessTags);
    if (result.status < 400 && result.username && action !== 'create') {
        if (action !== 'access-tags') sessions.invalidate(result.username);
        checkActiveGatewayConnections();
    }
    if (result.status < 400) logEvent('portal_user_' + action.replace('-', '_'), undefined, actor, { detail: result.username || username });
    return result;
}

async function usersPage(req, res, current) {
    if (req.method === 'POST') {
        const fields = await form(req);
        if (!validAdmin(current.key)) return res.writeHead(403).end();
        const action = fields.get('action');
        const username = fields.get('username');
        let result;
        if (!userActions.includes(action)) result = { status: 400, error: 'Invalid user action.' };
        else if (['create', 'reset'].includes(action) && fields.get('password') !== fields.get('confirmation')) {
            result = { status: 400, error: 'Passwords do not match.' };
        } else {
            try {
                const accessTags = accessTagsFromForm(fields);
                if ((action === 'add-access-tags' || action === 'remove-access-tags') && !accessTags?.length) {
                    throw new HttpError(400, 'Enter at least one access tag.');
                }
                result = await portalUserAction(action, username, {
                    password: fields.get('password'), role: fields.get('role'), accessTags
                }, current.username, () => validAdmin(current.key));
            } catch (error) {
                if (!(error instanceof HttpError)) throw error;
                result = failure(error.status, error.message);
            }
        }
        if (result.status >= 400) return usersForm(res, current, result.error, result.status);
        if (!valid(current.key)) return redirect(res, '/');
        const done = { create: 'created', reset: 'password-reset', delete: 'deleted', 'reset-mfa': 'mfa-reset',
            signout: 'signed-out' }[action] || 'updated';
        return redirect(res, '/users?' + new URLSearchParams({ [done]: result.username || username || '' }));
    }
    if (req.method !== 'GET') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const params = new URL(req.url, portalOrigin).searchParams;
    const messages = { created: 'User {} created.', 'password-reset': 'Password reset for {}. Their sessions were signed out.',
        deleted: 'User {} deleted.', updated: 'User {} updated.',
        'mfa-reset': 'Two-step verification reset for {}. They set it up again at next sign-in.',
        'signed-out': 'All sessions of {} were signed out.' };
    const key = Object.keys(messages).find(name => params.has(name));
    const user = key && normalizeUsername(params.get(key));
    return usersForm(res, current, '', 200, user ? messages[key].replace('{}', '<strong>' + escape(user) + '</strong>') : '');
}

const roleOptions = selected => Object.entries(roleNames).map(([role, name]) => '<option value="' + role + '"' +
    (role === selected ? ' selected' : '') + '>' + name + '</option>').join('');

function usersForm(res, current, error = '', status = 200, success = '') {
    const users = auth.listUsers();
    const rows = users.map(user => {
        const name = escape(user.username);
        const self = user.username === current.username;
        const hidden = '<input type="hidden" name="username" value="' + name + '">';
        const groups = portalGroups.groupsForUser(user.username);
        const directTags = '<form method="post" action="/users" class="inline-form">' + hidden +
            '<p><strong>Direct access tags</strong> ' + accessTagsText(user.accessTags) + '</p>' +
            accessTagsField([], 'Enter the tags to add or remove. Tags from groups also apply to this account.') +
            '<div class="actions"><button class="button secondary" name="action" value="add-access-tags">Add access tags</button>' +
            '<button class="button secondary" name="action" value="remove-access-tags">Remove access tags</button></div></form>';
        const manage = self ?
            '<p class="muted">This is your account. Use <a href="/password">Change password</a> to update your own password. ' +
            'Another administrator must change your account role or remove your account.</p>' + directTags :
            '<div class="manage-grid">' +
            '<form method="post" action="/users" class="inline-form">' + hidden +
            '<label class="field">Account role<select name="role">' + roleOptions(user.role) + '</select></label>' +
            '<button class="button secondary" name="action" value="role">Save role</button></form>' + directTags +
            '<form method="post" action="/users" class="inline-form">' + hidden +
            '<input type="hidden" name="action" value="' + (user.enabled ? 'disable' : 'enable') + '">' +
            '<p class="muted">' + (user.enabled ? 'Disabling signs the user out and blocks sign-in.' : 'Re-enable sign-in for this user.') + '</p>' +
            '<button class="button secondary">' + (user.enabled ? 'Disable user' : 'Enable user') + '</button></form>' +
            '<form method="post" action="/users" class="stack">' + hidden + '<input type="hidden" name="action" value="reset">' +
            '<h3>Reset password</h3><div class="form-grid">' +
            '<label class="field">New password<input type="password" name="password" minlength="12" autocomplete="new-password" required></label>' +
            '<label class="field">Confirm password<input type="password" name="confirmation" minlength="12" autocomplete="new-password" required></label>' +
            '</div><div class="actions"><button class="button secondary">Reset password</button></div></form>' +
            '<form method="post" action="/users" class="inline-form">' + hidden + '<input type="hidden" name="action" value="signout">' +
            '<p class="muted">End every portal, web UI and SSH session of this user now.</p>' +
            '<button class="button secondary">Sign out everywhere</button></form>' +
            (user.mfa ? '<form method="post" action="/users" class="inline-form">' + hidden + '<input type="hidden" name="action" value="reset-mfa">' +
                '<p class="muted">Use when the user lost their authenticator device.</p>' +
                '<button class="button secondary">Reset two-step verification</button></form>' : '') +
            '<form method="post" action="/users" class="danger-zone">' + hidden + '<input type="hidden" name="action" value="delete">' +
            '<h3>Delete user</h3><label class="check"><input type="checkbox" required> Permanently delete ' + name + '</label>' +
            '<button class="button danger">Delete user</button></form></div>';
        return '<section class="panel user-row"><div class="user-head"><div><h2>' + name + (self ? ' <span class="muted">(you)</span>' : '') +
            '</h2>' + (groups.length ? '<p class="muted">Groups: ' + groups.map(group =>
                '<a href="' + groupUrl(group) + '">' + escape(group) + '</a>').join(', ') + '</p>' : '') +
            '</div><div class="badges">' + badge(roleNames[user.effectiveRole], user.effectiveRole === 'admin' ? 'info' : 'neutral') +
            (user.mfa ? badge('Two-step on', 'ok') : badge('Two-step off', requireMfa ? 'warn' : 'neutral')) +
            (user.enabled ? badge('Enabled', 'ok') : badge('Disabled', 'danger')) + '</div></div>' +
            '<details><summary>Manage</summary>' + manage + '</details></section>';
    }).join('');
    return page(res, pageHead('Portal users', 'Operators can access gateways with matching personal or group tags. Administrator groups grant full portal access.') +
        notice(escape(error), 'error') + notice(success, 'success') +
        '<details class="panel add-panel"' + (error ? ' open' : '') + '><summary class="button">Add user</summary>' +
        '<form method="post" action="/users"><input type="hidden" name="action" value="create"><div class="form-grid">' +
        '<label class="field">Username<input name="username" pattern="[A-Za-z0-9][A-Za-z0-9._-]{2,63}" autocomplete="off" spellcheck="false" required>' +
        '<span class="hint">3–64 characters: letters, digits, dot, dash or underscore.</span></label>' +
        '<label class="field">Account role<select name="role">' + roleOptions('operator') + '</select></label>' +
        '<label class="field">Password<input type="password" name="password" minlength="12" autocomplete="new-password" required>' +
        '<span class="hint">At least 12 characters.</span></label>' +
        '<label class="field">Confirm password<input type="password" name="confirmation" minlength="12" autocomplete="new-password" required></label>' +
        accessTagsField([], 'These tags are assigned directly to the account.') +
        '</div><div class="actions"><button>Create user</button></div></form></details>' +
        '<h2 class="section-title">' + users.length + (users.length === 1 ? ' user' : ' users') + '</h2>' + rows, status);
}

const groupUrl = name => '/groups' + (name ? '?group=' + encodeURIComponent(name) : '');

function groupSettingsForm(group, fields) {
    const name = fields?.get('newName') ?? group?.name ?? '';
    const role = fields?.get('role') ?? group?.role ?? 'operator';
    return '<form method="post" action="' + groupUrl(group?.name) + '" class="panel">' +
        '<h2>' + (group ? 'Group settings' : 'New group') + '</h2><div class="form-grid">' +
        '<label class="field">Group name<input name="newName" value="' + escape(name) + '" ' +
        'pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{2,63}" maxlength="64" autocomplete="off" spellcheck="false" required>' +
        '<span class="hint">3–64 characters. Use letters, digits, dots, underscores or dashes.</span></label>' +
        '<label class="field">Group role<select name="role">' + roleOptions(role) + '</select>' +
        '<span class="hint">Administrator gives every enabled member full portal access.</span></label>' +
        (group ? '' : accessTagsField(fields && accessTagsFromForm(fields), 'Members inherit these tags.')) +
        '</div><div class="actions"><button name="action" value="' +
        (group ? 'update">Save group settings' : 'create">Create group') + '</button></div></form>';
}

function groupRemovalList(actionUrl, values, field, emptyText) {
    if (!values.length) return '<p class="muted">' + emptyText + '</p>';
    return '<ul class="group-entries">' + values.map(value => '<li><span>' + escape(value) + '</span>' +
        '<form method="post" action="' + actionUrl + '"><input type="hidden" name="' + field + '" value="' + escape(value) + '">' +
        '<button class="button danger-ghost small" name="action" value="remove-' + field + '" aria-label="Remove ' + field + ' ' +
        escape(value) + '">Remove</button></form></li>').join('') + '</ul>';
}

function groupDetailsForm(group) {
    const actionUrl = groupUrl(group.name);
    const members = portalGroups.members(group.name);
    const memberSet = new Set(members);
    const userOptions = auth.listUsers().filter(user => !memberSet.has(user.username)).map(user =>
        '<option value="' + escape(user.username) + '">' + escape(user.username) + '</option>').join('');
    return '<section class="panel"><h2>Access tags</h2>' +
        groupRemovalList(actionUrl, group.accessTags, 'tag', 'No access tags assigned.') +
        '<form method="post" action="' + actionUrl + '" class="inline-form">' +
        '<label class="field">Tags to add<input name="accessTags" autocomplete="off" spellcheck="false" required>' +
        '<span class="hint">Separate tags with commas. Members inherit these tags.</span></label>' +
        '<button class="button secondary" name="action" value="add-tags">Add tags</button></form></section>' +
        '<section class="panel"><h2>Members</h2>' + groupRemovalList(actionUrl, members, 'member', 'No members in this group.') +
        (userOptions ? '<form method="post" action="' + actionUrl + '" class="inline-form">' +
            '<div class="field"><label for="group-member">User</label>' +
            '<select id="group-member" name="member" required><option value="">Select a user</option>' +
            userOptions + '</select></div><button class="button secondary" name="action" value="add-member">Add member</button></form>' :
            '<p class="muted">There are no more users to add. <a href="/users">Manage users</a></p>') + '</section>' +
        '<form method="post" action="' + actionUrl + '" class="danger-zone"><h3>Delete group</h3>' +
        '<label class="check"><input type="checkbox" name="confirm" value="yes" required> Permanently delete ' + escape(group.name) +
        ' and remove its access grants.</label><button class="button danger" name="action" value="delete">Delete group</button></form>';
}

function groupsForm(res, group, { error = '', status = 200, success = '', fields } = {}) {
    const list = portalGroups.list().map(item => '<li><a href="' + groupUrl(item.name) + '"' +
        (item.name === group?.name ? ' aria-current="page"' : '') + '><span>' + escape(item.name) + '</span>' +
        badge(roleNames[item.role], item.role === 'admin' ? 'info' : 'neutral') + '</a></li>').join('');
    return page(res, pageHead('Groups', 'Assign portal roles and share gateway access tags with group members.') +
        notice(escape(error), 'error') + notice(escape(success), 'success') +
        '<div class="split"><aside class="panel group-list"><div class="panel-head"><h2>All groups</h2>' +
        '<a class="button small" href="/groups">New group</a></div>' +
        (list ? '<ul class="nav-list">' + list + '</ul>' : '<p class="muted">No groups yet.</p>') + '</aside>' +
        '<div class="stack">' + groupSettingsForm(group, fields) + (group ? groupDetailsForm(group) : '') + '</div></div>', status);
}

async function groupsPage(req, res, current, url) {
    if (req.method !== 'GET' && req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = req.method === 'POST' ? await form(req) : undefined;
    if (fields && !validAdmin(current.key)) return res.writeHead(403).end();
    const name = url.searchParams.get('group');
    const group = name && portalGroups.get(name);
    if (name && !group) return groupsForm(res, undefined, { error: 'Group not found.', status: 404 });
    if (!fields) {
        const messages = { created: 'Group created.', updated: 'Group updated.', deleted: 'Group deleted.' };
        const saved = url.searchParams.get('saved');
        return groupsForm(res, group, { success: Object.hasOwn(messages, saved) ? messages[saved] : '' });
    }
    const actor = current.username;
    const action = fields.get('action');
    let updated = group;
    try {
        if (action === 'create' || action === 'update') {
            const settings = { name: fields.get('newName'), role: fields.get('role') };
            if (action === 'create') updated = createPortalGroup({ ...settings, accessTags: accessTagsFromForm(fields) }, actor);
            else if (group) updated = updatePortalGroup(group.name, settings, actor);
            else throw new HttpError(404, 'Group not found.');
        } else {
            if (!group) throw new HttpError(404, 'Group not found.');
            if (action === 'add-tags') {
                const tags = accessTagsFromForm(fields);
                if (!tags?.length) throw new HttpError(400, 'Enter at least one access tag.');
                changePortalGroupTags(group.name, tags, true, actor);
            } else if (action === 'remove-tag') {
                changePortalGroupTags(group.name, [fields.get('tag')], false, actor);
            } else if (action === 'add-member' || action === 'remove-member') {
                changePortalGroupMembers(group.name, [fields.get('member')], action === 'add-member', actor);
            } else if (action === 'delete') {
                if (fields.get('confirm') !== 'yes') throw new HttpError(400, 'Confirm the group deletion.');
                deletePortalGroup(group.name, actor);
                updated = undefined;
            } else {
                throw new HttpError(400, 'Invalid group action.');
            }
        }
    } catch (error) {
        if (!(error instanceof HttpError)) throw error;
        const formFields = action === 'create' || action === 'update' ? fields : undefined;
        return groupsForm(res, group, { error: error.message, status: error.status, fields: formFields });
    }
    if (!validAdmin(current.key)) return redirect(res, '/');
    const saved = action === 'create' ? 'created' : action === 'delete' ? 'deleted' : 'updated';
    return redirect(res, groupUrl(updated?.name) + (updated ? '&' : '?') + 'saved=' + saved);
}

const dateTime = value => value ? new Date(value).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '—';

function groupedKey(secret) {
    return totp.base32(secret).match(/.{1,4}/g).join(' ');
}

function accountView(res, current, { error = '', success = '', status = 200, setup } = {}) {
    const mfa = auth.mfaEnabled(current.username);
    const own = sessions.entries(current.username);
    const sessionRows = own.map(([key, entry]) => '<tr><td>' + escape(dateTime(entry.created)) + '</td><td>' +
        escape(dateTime(entry.lastSeen)) + '</td><td>' + escape(entry.source) + '</td><td>' + escape(entry.agent || 'Unknown') +
        '</td><td>' + (key === current.key ? badge('This session', 'info') : '') + '</td></tr>').join('');
    let mfaSection;
    if (setup) {
        mfaSection = '<ol class="steps"><li>Open Microsoft Authenticator or another authenticator app and add an account by entering a setup key.</li>' +
            '<li>Account: <code>' + escape(current.username) + '</code> · Key: <code class="secret-key">' + escape(groupedKey(setup)) +
            '</code> · Type: time-based</li><li>Enter the 6-digit code the app shows.</li></ol>' +
            '<details><summary>Setup link for apps that accept otpauth URLs</summary><pre><code>' +
            escape(totp.otpauthUri(setup, current.username)) + '</code></pre></details>' +
            '<form method="post" action="/account/mfa" class="inline-form"><input type="hidden" name="action" value="enable">' +
            '<label class="field">Verification code<input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" required></label>' +
            '<button>Turn on two-step verification</button></form>';
    } else if (mfa) {
        mfaSection = '<p>' + badge('On', 'ok') + ' Sign-in asks for a code from your authenticator app.</p>' + (requireMfa ?
            '<p class="muted">Two-step verification is required on this portal. An administrator can reset it if you lose your device.</p>' :
            '<form method="post" action="/account/mfa" class="inline-form"><input type="hidden" name="action" value="disable">' +
            '<label class="field">Current password<input type="password" name="current" autocomplete="current-password" required></label>' +
            '<button class="button danger-ghost">Turn off</button></form>');
    } else {
        mfaSection = (requireMfa ? notice('This portal requires two-step verification. Set it up to continue.', 'warn') :
            '<p class="muted">Add a second step to sign-in with a code from an authenticator app.</p>') +
            '<form method="post" action="/account/mfa"><input type="hidden" name="action" value="start"><button>Set up two-step verification</button></form>';
    }
    return page(res, pageHead('Account', 'Signed in as <strong>' + escape(current.username) +
        '</strong> · ' + roleNames[current.role]) +
        notice(escape(error), 'error') + notice(success, 'success') +
        '<section class="panel"><h2>Two-step verification</h2>' + mfaSection + '</section>' +
        '<section class="panel"><div class="panel-head"><h2>Active sessions</h2>' + (own.length > 1 || sessions.hasPending(current.username) ?
            '<form method="post" action="/account/sessions"><input type="hidden" name="action" value="others">' +
            '<button class="button secondary small">Sign out other sessions</button></form>' : '') + '</div>' +
        '<p class="muted">Sessions end after ' + idleTimeout / 60000 + ' minutes without activity and ' + sessionLifetime / 3600000 + ' hours at most.</p>' +
        '<div class="table-wrap"><table><thead><tr><th>Signed in</th><th>Last activity</th><th>Source</th><th>Browser</th><th><span class="sr-only">Current</span></th></tr></thead><tbody>' +
        sessionRows + '</tbody></table></div></section>' +
        '<section class="panel narrow"><h2>Change password</h2>' +
        '<form method="post" action="/password"><input type="hidden" name="username" value="' + escape(current.username) + '" autocomplete="username">' +
        '<label class="field">Current password<input type="password" name="current" autocomplete="current-password" required></label>' +
        '<label class="field">New password<input type="password" name="password" minlength="12" autocomplete="new-password" required>' +
        '<span class="hint">At least 12 characters. All your sessions are signed out after the change.</span></label>' +
        '<label class="field">Confirm new password<input type="password" name="confirmation" minlength="12" autocomplete="new-password" required></label>' +
        '<div class="actions"><button>Change password</button></div></form></section>', status);
}

async function passwordPage(req, res, current, url) {
    if (req.method === 'GET') {
        const messages = {
            enabled: 'Two-step verification is on.', disabled: 'Two-step verification is off.'
        };
        const mfaState = url.searchParams.get('mfa');
        return accountView(res, current, {
            success: messages[mfaState] || (url.searchParams.has('signed-out') ? 'Your other sessions were signed out.' : '')
        });
    }
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = await form(req);
    if (!valid(current.key, true)) return res.writeHead(403).end();
    const show = (message, status) => accountView(res, current, { error: message, status });
    if (fields.get('password') !== fields.get('confirmation')) return show('Passwords do not match.', 400);
    const verified = await auth.authenticate(current.username, fields.get('current'), clientSource(req));
    if (verified.status !== 200) return show('Could not verify the current password. Try again later.', verified.status);
    const result = await auth.resetPassword(current.username, fields.get('password'), () => valid(current.key, true));
    if (result.status !== 204) return show(result.error, result.status);
    sessions.invalidate(current.username);
    logEvent('portal_password_changed', undefined, current.username);
    return redirect(res, '/');
}

async function mfaSettings(req, res, current) {
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'POST' }).end();
    const fields = await form(req);
    if (!valid(current.key, true)) return res.writeHead(403).end();
    const session = sessions.get(current.key);
    const action = fields.get('action');
    if (action === 'start') {
        if (auth.mfaEnabled(current.username)) return accountView(res, current, { error: 'Two-step verification is already on.', status: 409 });
        session.pendingTotp = totp.newSecret();
        return accountView(res, current, { setup: session.pendingTotp });
    }
    if (action === 'enable') {
        if (!session.pendingTotp) return accountView(res, current, { error: 'Start the setup again.', status: 409 });
        const result = await auth.enableMfa(current.username, session.pendingTotp, fields.get('code'));
        if (result.status !== 204) return accountView(res, current, { error: result.error, status: result.status, setup: session.pendingTotp });
        delete session.pendingTotp;
        session.mfaSetupRequired = false;
        logEvent('portal_mfa_enabled', undefined, current.username);
        return redirect(res, '/password?mfa=enabled');
    }
    if (action === 'disable') {
        if (requireMfa) return accountView(res, current, { error: 'Two-step verification is required on this portal.', status: 409 });
        const verified = await auth.authenticate(current.username, fields.get('current'), clientSource(req));
        if (verified.status !== 200) return accountView(res, current, { error: 'Could not verify the current password.', status: verified.status });
        auth.disableMfa(current.username);
        logEvent('portal_mfa_disabled', undefined, current.username);
        return redirect(res, '/password?mfa=disabled');
    }
    return accountView(res, current, { error: 'Invalid action.', status: 400 });
}

async function accountSessions(req, res, current) {
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'POST' }).end();
    const fields = await form(req);
    if (!valid(current.key, true) || fields.get('action') !== 'others') return res.writeHead(403).end();
    sessions.invalidate(current.username, current.key);
    logEvent('portal_sessions_revoked', undefined, current.username);
    return redirect(res, '/password?signed-out=1');
}

async function enrollmentSettingsPage(req, res, current) {
    const saved = store.db.prepare('SELECT * FROM enrollment_settings WHERE id = 1').get();
    const relayKey = await ensureRelayKey(store);
    const keyAuth = saved?.relay_auth === 'key';
    const automatic = automaticSettings(store.db);
    const field = (labelText, input, hint = '') => '<label class="field">' + labelText + input +
        (hint ? '<span class="hint">' + hint + '</span>' : '') + '</label>';
    const listenerState = enrollment ?
        notice('Enrollment listener running on <code>' + escape(enrollment.listenHost) + ':' + enrollment.port + '</code>.', 'success') :
        notice('The enrollment listener is not running. Save these settings, then restart the portal.', 'warn');
    const show = (message = '', status = 200) => page(res, pageHead('Enrollment',
        'Configure how gateways enroll. Use the global bundle for many gateways, or individual tokens per gateway profile.') +
        enrollmentTabs('settings') + notice(escape(message), status >= 400 ? 'error' : 'success') + listenerState +
        '<form method="post" action="/enrollment-settings" class="stack">' +
        '<section class="panel"><h2>HTTPS enrollment listener</h2>' +
        '<p class="muted">Gateways call this endpoint to enroll and renew their lease. Changes apply after a portal restart.</p><div class="form-grid">' +
        field('Listen IP', '<input name="listenHost" value="' + escape(saved?.listen_host || '127.0.0.1') + '" spellcheck="false" required>') +
        field('HTTPS port', '<input type="number" name="port" min="1" max="65535" value="' + escape(saved?.port || defaultEnrollmentPort) + '" required>') +
        field('TLS certificate path', '<input name="tlsCertFile" value="' + escape(saved?.tls_cert_file || '') + '" spellcheck="false" required>',
            'Absolute path to the PEM certificate.') +
        field('TLS private key path', '<input name="tlsKeyFile" value="' + escape(saved?.tls_key_file || '') + '" spellcheck="false" required>',
            'Absolute path to the matching private key.') +
        field('Enrollment CA path (optional)', '<input name="enrollmentCaFile" value="' +
            escape(saved?.enrollment_ca_file || '') + '" spellcheck="false">', 'Included in bundles when the certificate chains to a private CA.') +
        '</div></section>' +
        '<section class="panel"><h2>SSH relay</h2>' +
        '<p class="muted">The portal signs in here to install and remove each gateway’s restricted tunnel key. Changing the relay can affect existing gateways.</p><div class="form-grid">' +
        field('Relay platform', '<select name="platform"><option value="Windows"' + (saved?.relay_platform === 'Windows' ? ' selected' : '') +
            '>Windows</option><option value="Linux"' + (saved?.relay_platform === 'Linux' ? ' selected' : '') + '>Linux</option></select>') +
        field('Relay account', '<input name="target" value="' + escape(saved?.relay_target || '') + '" placeholder="tunnel@relay.example.net" spellcheck="false" required>',
            'Format: user@host') +
        field('Relay host public key path', '<input name="hostPublicKeyFile" value="' + escape(saved?.relay_host_public_key_file || '') + '" spellcheck="false" required>',
            'Obtain it from the relay’s trusted console.') +
        field('Sign-in method', '<select name="relayAuth"><option value="key"' + (keyAuth ? ' selected' : '') +
            '>Portal SSH key (recommended)</option><option value="password"' + (keyAuth ? '' : ' selected') + '>Password</option></select>',
            'With the key, the relay can turn off password sign-in for the tunnel account.') +
        field('Relay password', '<input type="password" name="relayPassword" autocomplete="new-password">',
            keyAuth ? 'Not used with key sign-in.' : saved ? 'Leave blank to keep the current password.' : 'Stored encrypted in the portal database.') +
        '</div><h3>Portal SSH key</h3><p class="muted">Add this line to <code>authorized_keys</code> of the relay tunnel account. ' +
        'Prefix it with <code>from="&lt;portal IP&gt;"</code> to accept it only from the portal server.</p>' +
        '<pre><code>' + escape(relayKey.public_key) + '</code></pre></section>' +
        '<section class="panel"><h2>Global reusable enrollment</h2>' +
        '<p class="muted">One bundle enrolls many gateways and assigns identities and ports automatically. Regenerate the bundle after changing these settings.</p>' +
        '<label class="check"><input type="checkbox" name="automaticEnabled" value="yes"' + (automatic.enabled ? ' checked' : '') +
        '> Enable global reusable enrollment</label>' +
        '<label class="check"><input type="checkbox" name="allowGlobalReenrollment" value="yes"' +
        (automatic.allow_reenrollment ? ' checked' : '') + '> Allow global re-enrollment of revoked gateways</label>' +
        notice('To restore a revoked gateway with a reusable bundle, the gateway must retain its device credential. ' +
            'If the credential was lost, issue an individual replacement bundle.') +
        '<h3>Gateway identity</h3><div class="form-grid">' +
        field('Identity source', '<select name="identityMode">' + identityModes.map(mode =>
            '<option value="' + mode + '"' + (automatic.identity_mode === mode ? ' selected' : '') + '>' +
            ({ 'public-ipv4': 'Public IPv4 address', 'interface-ipv4': 'IPv4 address of selected interface',
                'interface-mac': 'MAC address of selected interface' })[mode] + '</option>').join('') + '</select>',
            'MAC 00:1C:7F:CB:F4:60 → <code>gw7fcbf460</code> · IPv4 192.168.10.82 → <code>gw192-168-10-82</code>') +
        field('Interface name', '<input name="interfaceName" value="' + escape(automatic.interface_name) + '" maxlength="32" spellcheck="false" required>',
            'For example Mgmt or eth1. Collisions get a unique suffix; identities never change later.') +
        '</div><h3>Gateway web UI defaults</h3><div class="form-grid">' +
        field('HTTPS hostname', '<input name="automaticWebHost" value="' + escape(automatic.web_host) + '" spellcheck="false" required>',
            'A name on the gateway’s HTTPS certificate.') +
        field('HTTPS port', '<input type="number" name="automaticWebPort" min="1" max="65535" value="' + automatic.web_port + '" required>') +
        '</div><h3>Port allocation</h3><p class="muted">Each gateway reserves three ports from this range (browser, HTTPS tunnel, SSH tunnel).</p><div class="form-grid">' +
        field('First port', '<input type="number" name="portStart" min="1024" max="65535" value="' + automatic.port_start + '" required>') +
        field('Last port', '<input type="number" name="portEnd" min="1024" max="65535" value="' + automatic.port_end + '" required>') +
        '</div></section>' +
        '<div class="form-footer"><button>Save settings</button><span class="muted">Listener and relay changes apply after a restart.</span></div></form>', status);
    if (req.method === 'GET') return show(urlMessage(req.url));
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    const input = {
        listenHost: fields.get('listenHost'), port: Number(fields.get('port')),
        tlsCertFile: fields.get('tlsCertFile'), tlsKeyFile: fields.get('tlsKeyFile'),
        enrollmentCaFile: fields.get('enrollmentCaFile'),
        automatic: {
            enabled: fields.get('automaticEnabled') === 'yes', identityMode: fields.get('identityMode'),
            allowReenrollment: fields.get('allowGlobalReenrollment') === 'yes',
            interfaceName: fields.get('interfaceName')?.trim(), portStart: Number(fields.get('portStart')),
            portEnd: Number(fields.get('portEnd')), webHost: fields.get('automaticWebHost')?.trim().toLowerCase(),
            webPort: Number(fields.get('automaticWebPort'))
        },
        relay: { platform: fields.get('platform'), target: fields.get('target'), auth: fields.get('relayAuth') || 'password',
            hostPublicKeyFile: fields.get('hostPublicKeyFile'), password: fields.get('relayPassword') }
    };
    const result = await saveEnrollmentSettings(input, current.username, () => validAdmin(current.key));
    if (result.status !== 204) return show(result.error, result.status);
    return redirect(res, '/enrollment-settings?saved=1');
}

// Shared by the Enrollment settings page and the management API. Listener and relay changes apply after a restart.
async function saveEnrollmentSettings(input, actor, authorized = () => true) {
    if ([portalPort, addressPort, apiPort].includes(input.port) ||
        gateways.some(gateway => localPorts(gateway).includes(input.port)) ||
        store.db.prepare(`SELECT id FROM enrollment_profiles WHERE browser_port = ? OR web_tunnel_port = ?
            OR ssh_tunnel_port = ? LIMIT 1`).get(input.port, input.port, input.port)) {
        return failure(400, 'Choose an unused enrollment port.');
    }
    try {
        await saveSettings(store, input, authorized);
    } catch (error) {
        logError('enrollment', error);
        return failure(400, error instanceof HttpError ? error.message :
            'Could not save settings. Check the addresses, paths, credentials and database permissions.');
    }
    logEvent('enrollment_settings_changed', undefined, actor, { detail: 'relay sign-in ' + input.relay.auth });
    return { status: 204 };
}

function revokeAutomaticBundle(actor) {
    store.db.prepare("UPDATE automatic_enrollment SET token_hash = NULL, token_expires_at = NULL, access_tags = '[]' WHERE id = 1").run();
    automaticBundleRevocations++;
    logEvent('automatic_enrollment_bundle_revoked', undefined, actor);
}

async function saveAutomaticBundle({ secret, filename, origin, validityDays = 7, accessTags }, actor, authorized) {
    if (!enrollment) throw new HttpError(409, 'The enrollment listener is not running.');
    const settings = automaticSettings(store.db);
    if (!settings.enabled) throw new HttpError(409, 'Enable global reusable enrollment in Enrollment settings first.');
    if (![1, 7, 30, 90].includes(validityDays)) throw new HttpError(400, 'Choose a bundle validity period.');
    if (typeof secret !== 'string' || !hexSecret.test(secret)) throw new HttpError(400, 'Enter a 64-character hexadecimal secret.');
    const tokenHash = digest(secret).toString('hex');
    if (settings.token_hash === tokenHash) throw new HttpError(409, 'Generate a new reusable secret before replacing the bundle.');
    if (store.db.prepare('SELECT 1 FROM enrollment_profiles WHERE token_hash = ?').get(tokenHash)) {
        throw new HttpError(409, 'Choose a reusable secret different from every device credential.');
    }
    const tags = normalizeAccessTags(accessTags);
    if (tokenBundleUpdatePending) throw new HttpError(503, 'Another bundle is being saved. Retry shortly.');
    const revocations = automaticBundleRevocations;
    tokenBundleUpdatePending = true;
    let prepared;
    try {
        ensureBundleDirectory();
        prepared = await prepareEnrollmentBundle(enrollment, 'automatic', secret, filename, origin, bundleDirectory, undefined, settings);
        if (!authorized()) throw new HttpError(403, 'You no longer have permission to save this bundle.');
        if (revocations !== automaticBundleRevocations) throw new HttpError(409, 'The reusable bundle was revoked while saving.');
        prepared.save();
        const expires = Date.now() + validityDays * 86400000;
        store.db.prepare('UPDATE automatic_enrollment SET token_hash = ?, token_expires_at = ?, access_tags = ? WHERE id = 1')
            .run(tokenHash, expires, JSON.stringify(tags));
        logEvent('automatic_enrollment_bundle_saved', undefined, actor, { detail: 'valid ' + validityDays + ' days' });
        return { filename: prepared.filename, expiresAt: isoTime(expires), accessTags: tags };
    } catch (error) {
        if (error instanceof HttpError) throw error;
        logError('enrollment', error);
        throw new HttpError(error.status || 503, error.status ? error.message : 'Could not save the reusable bundle and secret.');
    } finally {
        prepared?.dispose();
        tokenBundleUpdatePending = false;
    }
}

async function automaticEnrollmentPage(req, res, current) {
    if (!enrollment) {
        return page(res, pageHead('Enrollment') + enrollmentTabs('automatic') + '<section class="panel">' +
            notice('The enrollment listener is not running. Configure the enrollment settings and restart the portal first.', 'warn') +
            '<a class="button" href="/enrollment-settings">Open enrollment settings</a></section>', 409);
    }
    const settings = automaticSettings(store.db);
    const show = (message = '', status = 200) => page(res,
        pageHead('Enrollment', 'One reusable bundle enrolls many gateways. Each gateway generates its own private key and device credential.') +
        enrollmentTabs('automatic') + notice(escape(message), status >= 400 ? 'error' : 'success') +
        '<section class="panel"><h2>Status</h2><dl class="mapping">' +
        '<dt>Global enrollment</dt><dd>' + (settings.enabled ? badge('Enabled', 'ok') : badge('Disabled', 'neutral') +
            ' <a href="/enrollment-settings">Enable in Settings</a>') + '</dd>' +
        '<dt>Re-enroll revoked gateways</dt><dd>' + (settings.allow_reenrollment ? badge('Allowed', 'warn') : badge('Not allowed', 'neutral')) + '</dd>' +
        '<dt>Reusable secret</dt><dd>' + (!settings.token_hash ? badge('Not set', 'warn') :
            settings.token_expires_at && settings.token_expires_at <= Date.now() ? badge('Expired ' + dateTime(settings.token_expires_at), 'danger') :
            badge('Active', 'ok') + (settings.token_expires_at ? ' until ' + escape(dateTime(settings.token_expires_at)) : ' · no expiry')) + '</dd>' +
        (settings.token_hash ? '<dt>Bundle access tags</dt><dd>' + accessTagsText(readAccessTags(settings.access_tags)) + '</dd>' : '') +
        '<dt>Identity source</dt><dd>' + escape(settings.identity_mode) + ' on <code>' + escape(settings.interface_name) + '</code></dd></dl>' +
        notice('<strong>Protect the bundle:</strong> anyone holding it can enroll new gateways' +
            (settings.allow_reenrollment ? ' and restore revoked ones' : '') + ' until it expires or you revoke it.', 'warn') +
        (settings.token_hash ? '<form method="post" action="/automatic-enrollment" class="inline-form">' +
            '<input type="hidden" name="action" value="revoke"><p class="muted">Stops new enrollments with every copy of the current bundle. ' +
            'Enrolled gateways keep working with their own device credentials.</p>' +
            '<button class="button danger-ghost">Revoke reusable bundle now</button></form>' : '') + '</section>' +
        '<form method="post" action="/automatic-enrollment" class="stack">' +
        '<section class="panel"><h2><span class="step">1</span>Reusable secret</h2>' +
        '<label class="field wide">Secret<input id="enrollment-secret" type="password" name="secret" pattern="[0-9A-Fa-f]{64}" ' +
        'minlength="64" maxlength="64" autocomplete="new-password" spellcheck="false" aria-describedby="automatic-secret-hint" required>' +
        '<span class="hint" id="automatic-secret-hint">Exactly 64 hexadecimal characters. Must differ from every device credential.</span></label>' +
        '<div class="actions"><button type="button" class="button secondary" id="generate-enrollment-secret">Generate</button>' +
        '<button type="button" class="button secondary" id="copy-enrollment-secret" disabled>Copy secret</button>' +
        '<span id="enrollment-secret-status" class="hint" role="status"></span></div></section>' +
        '<section class="panel"><h2><span class="step">2</span>Bundle</h2><div class="form-grid">' +
        '<label class="field">Bundle filename<input name="filename" value="automatic-enroll.sh" spellcheck="false" required>' +
        '<span class="hint">Saved on the portal server in <code>data/enrollments</code>. Must end in <code>-enroll.sh</code>.</span></label>' +
        '<label class="field">Enrollment HTTPS URL<input name="origin" type="url" placeholder="https://portal.example.net:' + defaultEnrollmentPort + '">' +
        '<span class="hint">The address gateways use to reach the enrollment listener.</span></label>' +
        '<label class="field">Bundle valid for<select name="validity">' + [['1', '1 day'], ['7', '7 days'], ['30', '30 days'], ['90', '90 days']]
            .map(([value, text]) => '<option value="' + value + '"' + (value === '7' ? ' selected' : '') + '>' + text + '</option>').join('') +
        '</select><span class="hint">After this, the bundle stops enrolling new gateways. Re-enrollment of revoked gateways stops too.</span></label>' +
        accessTagsField(readAccessTags(settings.access_tags), 'New gateways receive these tags. Rerunning the current bundle adds these tags to existing automatic gateways.') +
        '</div></section>' +
        '<section class="panel"><h2><span class="step">3</span>Save</h2>' +
        '<p class="muted">Saving replaces the reusable secret. Previously distributed bundles stop working for new enrollments; ' +
        'already enrolled gateways keep their device credentials.</p>' +
        '<label class="check"><input type="checkbox" name="confirm" value="yes" required> Replace the reusable enrollment secret</label>' +
        '<div class="actions"><button>Save reusable bundle</button></div></section>' +
        '</form><script src="/enrollment-token.js" defer></script>', status);
    if (req.method === 'GET') return show();
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    if (fields.get('action') === 'revoke') {
        revokeAutomaticBundle(current.username);
        Object.assign(settings, automaticSettings(store.db));
        return show('The reusable bundle was revoked. Existing copies can no longer enroll gateways.');
    }
    if (fields.get('confirm') !== 'yes') return show('Confirm that you want to replace the reusable secret.', 400);
    try {
        const bundle = await saveAutomaticBundle({
            secret: fields.get('secret'), filename: fields.get('filename'), origin: fields.get('origin'),
            validityDays: Number(fields.get('validity') || 7), accessTags: accessTagsFromForm(fields)
        }, current.username, () => validAdmin(current.key));
        return page(res, pageHead('Enrollment') + enrollmentTabs('automatic') +
            notice('Reusable bundle saved: ' + escape(path.join(bundleDirectory, bundle.filename)) + '. It enrolls gateways until ' +
                escape(dateTime(new Date(bundle.expiresAt))) + '.', 'success') + '<section class="panel"><h2>Next steps</h2><ol class="steps">' +
            '<li>Download the bundle and copy it to each gateway over a trusted channel (for example SCP to Expert mode).</li>' +
            '<li>On each gateway run <code>sh ' + escape(bundle.filename) + '</code>. It creates its own key and device credential.</li>' +
            '<li>Delete the bundle from the server when the rollout is done, or revoke it on this page.</li></ol>' +
            bundleActions(bundle.filename) + '</section>');
    } catch (error) {
        if (!(error instanceof HttpError)) throw error;
        if (error.status === 403) return res.writeHead(403).end();
        Object.assign(settings, automaticSettings(store.db));
        return show(error.message, error.status);
    }
}

function auditPage(req, res, url) {
    if (req.method !== 'GET') return res.writeHead(405, { Allow: 'GET' }).end();
    const filter = name => (url.searchParams.get(name) || '').trim().slice(0, 64);
    const filters = { actor: filter('user'), gatewayId: filter('gateway'), event: filter('event') };
    const pageNumber = paginationPage(url);
    const { rows, more } = audit.page({ ...filters, page: pageNumber });
    const link = number => '/audit?' + new URLSearchParams({ user: filters.actor, gateway: filters.gatewayId, event: filters.event, page: String(number) });
    const tableRows = rows.map(row => '<tr><td>' + escape(dateTime(row.at)) + '</td><td>' + escape(row.event.replaceAll('_', ' ')) +
        '</td><td>' + escape(row.actor || '—') + '</td><td>' + (row.gateway_id ? '<code>' + escape(row.gateway_id) + '</code>' : '—') +
        '</td><td>' + escape(row.source || '') + '</td><td>' + escape(row.detail || '') + '</td></tr>').join('');
    const navigation = (pageNumber ? '<a class="button ghost small" href="' + escape(link(pageNumber - 1)) + '">← Newer</a> ' : '') +
        (more ? '<a class="button ghost small" href="' + escape(link(pageNumber + 1)) + '">Older →</a>' : '');
    return page(res, pageHead('Audit log', 'Sign-ins, gateway access and every change to users, enrollment and gateways. Entries are kept for 400 days.') +
        '<form method="get" action="/audit" class="gateway-search-form" role="search">' +
        '<label class="field">User<input name="user" value="' + escape(filters.actor) + '" maxlength="64" spellcheck="false"></label>' +
        '<label class="field">Gateway ID<input name="gateway" value="' + escape(filters.gatewayId) + '" maxlength="64" spellcheck="false"></label>' +
        '<label class="field">Event starts with<input name="event" value="' + escape(filters.event) + '" maxlength="64" placeholder="portal_login" spellcheck="false"></label>' +
        '<button>Filter</button><a class="button ghost" href="/audit">Clear</a></form>' +
        (tableRows ? '<div class="table-wrap"><table><thead><tr><th>Time</th><th>Event</th><th>User</th><th>Gateway</th><th>Source</th><th>Detail</th></tr></thead><tbody>' +
            tableRows + '</tbody></table></div>' : '<section class="panel empty"><p>No matching audit entries.</p></section>') +
        (navigation ? '<nav class="pagination" aria-label="Audit pages">' + navigation + '</nav>' : ''), 200, { title: 'Audit log', wide: true });
}

const scopeLabels = {
    register: 'Register gateways', unregister: 'Unregister gateways', status: 'Read gateway status',
    gateways: 'Manage gateways (list, labels, access tags, removal)', profiles: 'Manage enrollment profiles',
    groups: 'Manage groups, access tags and memberships',
    enrollment: 'Manage enrollment settings', bundles: 'Download individual enrollment bundles',
    alerts: 'Manage alert settings', audit: 'Read the audit log',
    tokens: 'Manage API tokens (only its own scopes)', users: 'Manage portal users (administrator equivalent)'
};

async function apiTokensPage(req, res, current) {
    const endpoint = apiPort ? 'http://localhost:' + apiPort : remoteAccess ? '' : portalOrigin;
    const show = (message = '', status = 200, created) => {
        const rows = apiTokens.list().map(row => '<tr><td>' + escape(row.name) + '</td><td>' + row.scopes.map(scope => badge(escape(scope), 'info')).join(' ') +
            '</td><td>' + escape(dateTime(row.created_at)) + ' by ' + escape(row.created_by) + '</td><td>' +
            (row.expires_at && row.expires_at <= Date.now() ? badge('Expired', 'danger') : escape(row.expires_at ? dateTime(row.expires_at) : 'Never')) +
            '</td><td>' + escape(dateTime(row.last_used_at)) + '</td><td class="row-actions"><form method="post" action="/api-tokens">' +
            '<input type="hidden" name="action" value="revoke"><input type="hidden" name="id" value="' + escape(row.id) + '">' +
            '<button class="button danger-ghost small">Revoke</button></form></td></tr>').join('');
        return page(res, pageHead('Enrollment', 'Named, scoped tokens for scripts that call the provisioning and management API.') +
            enrollmentTabs('api') + notice(escape(message), status >= 400 ? 'error' : 'success') +
            (created ? '<section class="panel"><h2>Copy the new token now</h2>' +
                notice('This is the only time the token is shown. Store it in your secret vault (for example HashiCorp Vault or Azure Key Vault), not in a file.', 'warn') +
                '<pre><code>' + escape(created) + '</code></pre></section>' : '') +
            '<section class="panel"><h2>Endpoint</h2>' + (endpoint ?
                '<p>Scripts call <code>' + escape(endpoint) + '/api/…</code> from the portal server itself.</p>' :
                notice('Set <code>GATEWAY_API_PORT</code> to enable the loopback provisioning API. It is never served through the reverse proxy.', 'warn')) +
            (registrationToken ? notice('The legacy <code>GATEWAY_REGISTRATION_TOKEN</code> environment token is also active. Replace it with a scoped token and remove it.', 'warn') : '') +
            '</section>' +
            '<details class="panel add-panel"><summary class="button">Create token</summary>' +
            '<form method="post" action="/api-tokens"><input type="hidden" name="action" value="create"><div class="form-grid">' +
            '<label class="field">Name<input name="name" maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9 ._\\-]{0,63}" placeholder="provisioning-pipeline" required></label>' +
            '<label class="field">Valid for<select name="validity"><option value="30">30 days</option><option value="90" selected>90 days</option>' +
            '<option value="365">365 days</option></select></label></div>' +
            '<fieldset class="choices"><legend>Scopes</legend>' + apiScopes.map(scope => '<label class="check"><input type="checkbox" name="scope" value="' +
                scope + '"' + (scope === 'register' ? ' checked' : '') + '> ' + escape(scopeLabels[scope]) +
                '</label>').join('') + '</fieldset>' +
            '<div class="actions"><button>Create token</button></div></form></details>' +
            (rows ? '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Scopes</th><th>Created</th><th>Expires</th><th>Last used</th>' +
                '<th><span class="sr-only">Action</span></th></tr></thead><tbody>' + rows + '</tbody></table></div>' :
                '<section class="panel empty"><p>No API tokens yet.</p></section>'), status);
    };
    if (req.method === 'GET') return show();
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    if (fields.get('action') === 'create') {
        const result = apiTokens.create(fields.get('name'), fields.getAll('scope'), current.username, Number(fields.get('validity')));
        if (result.status !== 201) return show(result.error, result.status);
        logEvent('api_token_created', undefined, current.username, { detail: result.name });
        return show('Token ' + result.name + ' created.', 201, result.secret);
    }
    if (fields.get('action') === 'revoke') {
        const result = apiTokens.revoke(fields.get('id'));
        if (result.status !== 204) return show(result.error, result.status);
        logEvent('api_token_revoked', undefined, current.username, { detail: result.name });
        return show('Token ' + result.name + ' revoked.');
    }
    return show('Invalid action.', 400);
}

function listBundles() {
    const files = [];
    for (const [location, directory] of Object.entries(bundleLocations)) {
        let names = [];
        try {
            names = fs.readdirSync(directory);
        } catch {
            continue;
        }
        for (const name of names.filter(value => bundleFilename.test(value))) {
            const stat = fs.lstatSync(path.join(directory, name), { throwIfNoEntry: false });
            if (stat?.isFile()) files.push({ location, name, size: stat.size, modified: stat.mtimeMs });
        }
    }
    return files.sort((a, b) => b.modified - a.modified);
}

async function bundleFilesPage(req, res, current) {
    const show = (message = '', status = 200) => {
        const rows = listBundles().map(file => {
            const hidden = '<input type="hidden" name="location" value="' + file.location + '"><input type="hidden" name="filename" value="' + escape(file.name) + '">';
            return '<tr><td><code>' + escape(file.name) + '</code></td><td>' + (file.location === 'data' ? 'data/enrollments' :
                badge('Project folder (old location)', 'warn')) + '</td><td>' + Math.ceil(file.size / 1024) + ' KB</td><td>' +
                escape(dateTime(file.modified)) + '</td><td class="row-actions"><form method="post" action="/enrollment-bundles">' + hidden +
                '<button name="action" value="download" class="button small secondary">Download</button></form>' +
                '<form method="post" action="/enrollment-bundles">' + hidden +
                '<button name="action" value="delete" class="button small danger-ghost">Delete</button></form></td></tr>';
        }).join('');
        return page(res, pageHead('Enrollment', 'Bundles contain enrollment secrets. Download them to transfer to gateways, then delete them from the server.') +
            enrollmentTabs('bundles') + notice(escape(message), status >= 400 ? 'error' : 'success') +
            (rows ? '<div class="table-wrap"><table><thead><tr><th>File</th><th>Location</th><th>Size</th><th>Modified</th>' +
                '<th><span class="sr-only">Actions</span></th></tr></thead><tbody>' + rows + '</tbody></table></div>' :
                '<section class="panel empty"><p>No bundle files on the server.</p></section>'), status);
    };
    if (req.method === 'GET') return show();
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    const name = fields.get('filename') || '';
    const directory = bundleLocations[fields.get('location')];
    // Only names from the directory listing are accepted, so no path from the form reaches the file system.
    const file = directory && bundleFilename.test(name) &&
        listBundles().find(entry => entry.name === name && bundleLocations[entry.location] === directory);
    if (!file) return show('That bundle file no longer exists.', 404);
    const fullPath = path.join(directory, file.name);
    if (fields.get('action') === 'download') {
        const data = fs.readFileSync(fullPath);
        logEvent('enrollment_bundle_downloaded', undefined, current.username, { detail: file.name, source: clientSource(req) });
        res.writeHead(200, {
            'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment; filename="' + file.name + '"',
            'Cache-Control': 'no-store', 'Content-Length': data.length
        });
        return res.end(data);
    }
    if (fields.get('action') === 'delete') {
        fs.rmSync(fullPath, { force: true });
        logEvent('enrollment_bundle_deleted', undefined, current.username, { detail: file.name });
        return show('Deleted ' + file.name + ' from the server.');
    }
    return show('Invalid action.', 400);
}

async function alertsPage(req, res, current) {
    const show = (message = '', status = 200, values = alerts.settings(), results) => {
        const { webhook, syslog, email } = values;
        const field = (labelText, input, hint = '') => '<label class="field">' + labelText + input +
            (hint ? '<span class="hint">' + hint + '</span>' : '') + '</label>';
        const select = (name, current, options) => '<select name="' + name + '">' + options.map(([value, text]) =>
            '<option value="' + value + '"' + (value === current ? ' selected' : '') + '>' + text + '</option>').join('') + '</select>';
        const events = (name, current) => field('Send', select(name, current,
            [['none', 'Nothing'], ['tunnel', 'Tunnel alerts only'], ['all', 'All audit events and tunnel alerts']]));
        const input = (name, value, extra = '') => '<input name="' + name + '" value="' + escape(value ?? '') + '" spellcheck="false"' + extra + '>';
        const secret = (name, set, clearName) => '<input type="password" name="' + name + '" autocomplete="new-password">' +
            (set ? '<label class="check"><input type="checkbox" name="' + clearName + '" value="yes"> Remove the stored value</label>' : '');
        const outcome = results ? '<section class="panel"><h2>Test result</h2>' + (Object.keys(results).length ?
            '<dl class="mapping">' + Object.entries(results).map(([channel, result]) => '<dt>' + escape(channel) + '</dt><dd>' +
                (result === 'sent' ? badge('Sent', 'ok') : badge('Failed', 'danger') + ' ' + escape(result)) + '</dd>').join('') + '</dl>' :
            '<p class="muted">No channel is configured.</p>') + '</section>' : '';
        return page(res, pageHead('Alerts', 'Forward audit events and tunnel alerts to a webhook, syslog or email.') +
            notice(escape(message), status >= 400 ? 'error' : 'success') + outcome +
            '<form method="post" action="/alerts" class="stack">' +
            '<section class="panel"><h2>Tunnel alerts</h2><div class="form-grid">' +
            field('Alert when a tunnel is down for (minutes)', '<input type="number" name="tunnelDownMinutes" min="0" max="1440" value="' +
                escape(values.tunnelDownMinutes) + '" required>', '0 turns tunnel alerts off. A recovery alert follows when it comes back.') +
            '</div></section>' +
            '<section class="panel"><h2>Webhook</h2><p class="muted">JSON POST per event, with a <code>text</code> field for chat tools.</p><div class="form-grid">' +
            field('URL', input('webhookUrl', webhook.url, ' placeholder="https://hooks.example.com/gateway-access"'), 'Leave empty to turn the webhook off.') +
            field('Bearer token (optional)', secret('webhookToken', values.webhookTokenSet, 'clearWebhookToken'),
                values.webhookTokenSet ? 'Stored encrypted. Leave blank to keep it.' : 'Sent as Authorization: Bearer. Stored encrypted.') +
            events('webhookEvents', webhook.events) + '</div></section>' +
            '<section class="panel"><h2>Syslog / SIEM</h2><p class="muted">RFC 5424, facility local0. TCP and TLS use octet counting.</p><div class="form-grid">' +
            field('Host', input('syslogHost', syslog.host, ' placeholder="siem.example.com"'), 'Leave empty to turn syslog off.') +
            field('Port', '<input type="number" name="syslogPort" min="1" max="65535" value="' + escape(syslog.port) + '">') +
            field('Protocol', select('syslogProtocol', syslog.protocol, [['udp', 'UDP'], ['tcp', 'TCP'], ['tls', 'TLS']])) +
            events('syslogEvents', syslog.events) + '</div></section>' +
            '<section class="panel"><h2>Email</h2><div class="form-grid">' +
            field('SMTP host', input('emailHost', email.host, ' placeholder="smtp.example.com"'), 'Leave empty to turn email off.') +
            field('Port', '<input type="number" name="emailPort" min="1" max="65535" value="' + escape(email.port) + '">') +
            field('Security', select('emailSecurity', email.security, [['starttls', 'STARTTLS (required)'], ['tls', 'TLS'], ['none', 'None']])) +
            field('User name (optional)', input('emailUser', email.user, ' autocomplete="off"')) +
            field('Password', secret('emailPassword', values.smtpPasswordSet, 'clearEmailPassword'),
                values.smtpPasswordSet ? 'Stored encrypted. Leave blank to keep it.' : 'Stored encrypted.') +
            field('From', input('emailFrom', email.from, ' placeholder="gateway-access@example.com"')) +
            field('To', input('emailTo', email.to, ' placeholder="noc@example.com, security@example.com"'), 'Up to 20 addresses.') +
            events('emailEvents', email.events) + '</div></section>' +
            '<div class="form-footer"><button name="action" value="save">Save settings</button>' +
            '<button class="button secondary" name="action" value="test">Save and send test alert</button></div></form>', status);
    };
    if (req.method === 'GET') return show(new URL(req.url, portalOrigin).searchParams.has('saved') ? 'Alert settings saved.' : '');
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    const input = {
        tunnelDownMinutes: fields.get('tunnelDownMinutes'),
        webhook: { url: fields.get('webhookUrl'), events: fields.get('webhookEvents') },
        syslog: { host: fields.get('syslogHost'), port: fields.get('syslogPort'), protocol: fields.get('syslogProtocol'),
            events: fields.get('syslogEvents') },
        email: { host: fields.get('emailHost'), port: fields.get('emailPort'), security: fields.get('emailSecurity'),
            user: fields.get('emailUser'), from: fields.get('emailFrom'), to: fields.get('emailTo'), events: fields.get('emailEvents') }
    };
    try {
        await alerts.save(input, {
            webhookToken: fields.get('webhookToken'), clearWebhookToken: fields.get('clearWebhookToken') === 'yes',
            smtpPassword: fields.get('emailPassword'), clearSmtpPassword: fields.get('clearEmailPassword') === 'yes'
        });
    } catch (error) {
        if (!(error instanceof AlertError)) logError('alerts', error);
        const message = error instanceof AlertError ? error.message : 'Could not save the alert settings.';
        const values = { ...alerts.settings(), tunnelDownMinutes: input.tunnelDownMinutes,
            webhook: { url: input.webhook.url || '', events: input.webhook.events },
            syslog: { ...input.syslog, host: input.syslog.host || '' }, email: { ...input.email, host: input.email.host || '' } };
        return show(message, 400, values);
    }
    logEvent('alert_settings_changed', undefined, current.username);
    if (fields.get('action') === 'test') return show('Alert settings saved. Test alert sent to the configured channels.', 200,
        alerts.settings(), await alerts.test(current.username));
    return redirect(res, '/alerts?saved=1');
}

function urlMessage(url) {
    return new URL(url, portalOrigin).searchParams.has('saved') ? 'Settings saved. Restart the portal to apply them.' : '';
}

function paginationPage(url) {
    const value = url.searchParams.get('page') || '0';
    return /^\d{1,6}$/.test(value) ? Math.min(Number(value), 100000) : 0;
}

async function enrollmentProfilesPage(req, res, current, url) {
    const id = url.searchParams.get('id') || '';
    const saved = id ? store.db.prepare('SELECT * FROM enrollment_profiles WHERE id = ?').get(id) : undefined;
    const profile = saved && profileSettings(saved);
    const show = (message = '', status = 200) => {
        const pageNumber = paginationPage(url);
        const rows = store.db.prepare('SELECT id, name FROM enrollment_profiles ORDER BY id LIMIT 51 OFFSET ?').all(pageNumber * 50);
        const list = rows.slice(0, 50).map(row => '<li><a href="/enrollment-profiles?id=' + encodeURIComponent(row.id) + '"' +
            (row.id === id ? ' aria-current="page"' : '') + '><span>' + escape(row.name || row.id) + '</span><code>' + escape(row.id) + '</code>' +
            (findEnrollmentGateway(row.id) ? badge('Registered', 'info') : '') + '</a></li>').join('');
        const navigation = (pageNumber ? '<a class="button ghost small" href="/enrollment-profiles?page=' + (pageNumber - 1) + '">← Previous</a> ' : '') +
            (rows.length > 50 ? '<a class="button ghost small" href="/enrollment-profiles?page=' + (pageNumber + 1) + '">Next →</a>' : '');
        const registered = saved && findEnrollmentGateway(id);
        const portField = (name, labelText, hint) => '<label class="field">' + labelText + '<input type="number" name="' + name +
            '" min="1" max="65535" value="' + escape(profile?.[name] || '') + '"' + (registered ? ' readonly' : '') + ' required>' +
            '<span class="hint">' + hint + '</span></label>';
        const deleteForm = saved && !registered ? '<form method="post" action="/enrollment-profiles" class="danger-zone">' +
            '<input type="hidden" name="id" value="' + escape(id) + '"><input type="hidden" name="action" value="delete">' +
            '<h3>Delete profile</h3><label class="check"><input type="checkbox" required> Permanently delete profile ' + escape(id) + '</label>' +
            '<button class="button danger">Delete profile</button></form>' : '';
        return page(res, pageHead('Enrollment', 'A profile defines one gateway’s identity and ports for individual enrollment.') +
            enrollmentTabs('profiles') + notice(escape(message), 'error') +
            '<div class="split"><aside class="panel profile-list"><div class="panel-head"><h2>Profiles</h2>' +
            '<a class="button small" href="/enrollment-profiles">New profile</a></div>' +
            (list ? '<ul class="nav-list">' + list + '</ul>' : '<p class="muted">No profiles yet.</p>') +
            (navigation ? '<nav class="pagination">' + navigation + '</nav>' : '') + '</aside>' +
            '<div class="stack"><form method="post" action="/enrollment-profiles" class="panel">' +
            '<h2>' + (saved ? 'Edit ' + escape(profile?.name || id) : 'New gateway profile') + '</h2>' +
            (registered ? notice('This gateway is registered. Its identity and ports are locked. ' +
                '<a href="/gateway?id=' + encodeURIComponent(id) + '">Manage its access tags</a>.', 'info') : '') +
            '<h3>Identity</h3><div class="form-grid">' +
            '<label class="field">Gateway ID<input name="id" value="' + escape(id) + '" pattern="[A-Za-z0-9][A-Za-z0-9-]*" spellcheck="false" required' +
            (saved ? ' readonly' : '') + '><span class="hint">Lowercase letters, digits and dashes. Cannot be changed later.</span></label>' +
            '<label class="field">Display name<input name="name" value="' + escape(profile?.name || '') + '"' + (registered ? ' readonly' : '') + ' required></label>' +
            (registered ? '' : accessTagsField(profile?.accessTags, 'The gateway receives these tags when it registers.')) +
            '</div><h3>Gateway web UI</h3><div class="form-grid">' +
            '<label class="field">HTTPS hostname<input name="webHost" value="' + escape(profile?.webHost || '') + '" spellcheck="false"' +
            (registered ? ' readonly' : '') + ' required><span class="hint">A name on the gateway’s HTTPS certificate.</span></label>' +
            portField('webPort', 'HTTPS port on the gateway', 'For example 443 or 4434.') +
            '<label class="field">Gateway CA path (optional)<input name="webCaFile" value="' +
            escape(profile?.webCaFile || '') + '" spellcheck="false"><span class="hint">Absolute path to a PEM file for a private CA.</span></label>' +
            '</div><h3>Ports</h3><p class="muted">Browser and tunnel ports must be unique across all gateways and differ from the portal ports.</p><div class="form-grid">' +
            portField('browserPort', 'Local browser port', 'Where the browser opens this gateway’s web UI.') +
            portField('webTunnelPort', 'HTTPS tunnel port', 'Loopback port carrying the gateway web UI.') +
            portField('sshTunnelPort', 'SSH tunnel port', 'Loopback port carrying the gateway SSH service.') +
            portField('reportRelayPort', 'Relay address-report port', 'Relay port for private address reports, for example 18080.') +
            '</div><div class="form-footer"><button name="action" value="save">Save profile</button>' +
            (saved && enrollment ? '<a class="button ghost" href="/enrollment-tokens?id=' + encodeURIComponent(id) + '">Enrollment token →</a>' : '') +
            '</div></form>' + deleteForm + '</div></div>', status, { wide: true });
    };
    if (req.method === 'GET') return show();
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'GET, POST' }).end();
    const fields = await form(req);
    if (!validAdmin(current.key)) return res.writeHead(403).end();
    const profileId = fields.get('id');
    if (!profileId || !label.test(profileId.toLowerCase())) return show('Use a valid gateway ID.', 400);
    if (fields.get('action') === 'delete') {
        const result = deleteEnrollmentProfile(profileId, current.username);
        return result.status === 204 ? redirect(res, '/enrollment-profiles') : show(result.error, result.status);
    }
    if (fields.get('action') !== 'save') return show('Invalid profile action.', 400);
    const result = saveEnrollmentProfile(profileId, {
        name: fields.get('name')?.trim(), webHost: fields.get('webHost')?.trim().toLowerCase(),
        webPort: Number(fields.get('webPort')), browserPort: Number(fields.get('browserPort')),
        webTunnelPort: Number(fields.get('webTunnelPort')), sshTunnelPort: Number(fields.get('sshTunnelPort')),
        reportRelayPort: Number(fields.get('reportRelayPort')), webCaFile: fields.get('webCaFile')?.trim() || undefined,
        accessTags: accessTagsFromForm(fields)
    }, current.username);
    if (result.status >= 400) return show(result.error, result.status);
    return redirect(res, '/enrollment-profiles?id=' + encodeURIComponent(profileId));
}

// Shared by the Gateway profiles page and the management API.
function deleteEnrollmentProfile(profileId, actor) {
    if (findEnrollmentGateway(profileId)) return failure(409, 'A registered gateway profile cannot be deleted.');
    let deleted;
    store.db.exec('BEGIN IMMEDIATE');
    try {
        store.db.prepare('DELETE FROM automatic_enrollment_devices WHERE gateway_id = ?').run(profileId);
        deleted = store.db.prepare('DELETE FROM enrollment_profiles WHERE id = ?').run(profileId);
        store.db.exec('COMMIT');
    } catch (error) {
        store.db.exec('ROLLBACK');
        logError('enrollment', error);
        return failure(503, 'Could not delete the profile and device binding. Retry shortly.');
    }
    if (!deleted.changes) return failure(404, 'Profile not found.');
    enrollment?.profiles.delete(profileId);
    logEvent('enrollment_profile_deleted', profileId, actor);
    return { status: 204 };
}

// Creates or updates a profile. A registered gateway keeps its identity and ports; only the CA path can change.
function saveEnrollmentProfile(profileId, candidate, actor) {
    const registered = findGateway(profileId);
    if (registered && registered.id !== profileId) return failure(409, 'Gateway IDs must be unique regardless of case.');
    const created = !store.db.prepare('SELECT 1 FROM enrollment_profiles WHERE id = ?').get(profileId);
    const ports = localPorts(candidate);
    if (typeof candidate.name !== 'string' || !candidate.name || candidate.name.length > 120 ||
        typeof candidate.webHost !== 'string' || !candidate.webHost || !hostname(candidate.webHost) ||
        ![...ports, candidate.webPort, candidate.reportRelayPort].every(validPort) ||
        new Set(ports).size !== 3 || ports.includes(portalPort) || ports.includes(addressPort) ||
        ports.includes(enrollment?.port || store.db.prepare('SELECT port FROM enrollment_settings WHERE id = 1').get()?.port) ||
        [portalPort, apiPort, ...ports].includes(candidate.reportRelayPort) ||
        (candidate.webCaFile !== undefined && (typeof candidate.webCaFile !== 'string' || !path.isAbsolute(candidate.webCaFile)))) {
        return failure(400, 'Invalid profile settings or conflicting ports.');
    }
    const conflict = store.db.prepare(`SELECT id FROM enrollment_profiles WHERE id != ? AND
        (browser_port IN (?, ?, ?) OR web_tunnel_port IN (?, ?, ?) OR ssh_tunnel_port IN (?, ?, ?)) LIMIT 1`)
        .get(profileId, ...ports, ...ports, ...ports);
    const reportConflict = store.db.prepare(`SELECT id FROM enrollment_profiles WHERE id != ? AND
        (? IN (browser_port, web_tunnel_port, ssh_tunnel_port) OR report_relay_port IN (?, ?, ?)) LIMIT 1`)
        .get(profileId, candidate.reportRelayPort, ...ports);
    if (conflict || reportConflict || gateways.some(gateway => gateway.id !== profileId &&
        (localPorts(gateway).some(port => ports.includes(port) || port === candidate.reportRelayPort) ||
            ports.includes(gateway.reportRelayPort)))) {
        return failure(409, 'A profile or gateway already uses one of these ports. The address-report port must not be another gateway’s port.');
    }
    if (registered && ['name', 'webHost', 'webPort', 'browserPort', 'webTunnelPort', 'sshTunnelPort', 'reportRelayPort']
        .some(field => registered[field] !== undefined && registered[field] !== candidate[field])) {
        return failure(409, 'A registered gateway must keep its existing configuration.');
    }
    try {
        saveProfile(store.db, profileId, candidate);
        const row = store.db.prepare('SELECT * FROM enrollment_profiles WHERE id = ?').get(profileId);
        if (enrollment) enrollment.profiles.set(profileId, {
            settings: { ...candidate, accessTags: readAccessTags(row.access_tags) },
            tokenHash: row.token_hash ? Buffer.from(row.token_hash, 'hex') : undefined
        });
    } catch (error) {
        if (error instanceof HttpError) return failure(error.status, error.message);
        logError('enrollment', error);
        return failure(503, 'Could not save the profile. Check database access.');
    }
    logEvent('enrollment_profile_saved', profileId, actor);
    return { status: created ? 201 : 200 };
}

// Management API: the administrator pages as JSON endpoints on the loopback API listener. Every route needs a token
// with its scope; changes are audited with the token as actor, exactly like the matching page.
const isoTime = value => value ? new Date(value).toISOString() : null;
const apiPageSize = 100;

function noContent(res) {
    securityHeaders(res);
    res.writeHead(204, { 'Cache-Control': 'no-store' }).end();
}

function apiResult(res, result, body) {
    if (result.status >= 400) return json(res, result.status, { error: result.error });
    return body === undefined ? noContent(res) : json(res, result.status === 204 ? 200 : result.status, body);
}

function apiObject(input, allowed, required = []) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new HttpError(400, 'Send a JSON object.');
    const unknown = Object.keys(input).find(key => !allowed.includes(key));
    if (unknown !== undefined) throw new HttpError(400, 'Unknown field: ' + unknown.slice(0, 64) + '.');
    const missing = required.find(key => !Object.hasOwn(input, key));
    if (missing) throw new HttpError(400, 'Missing field: ' + missing + '.');
    return input;
}

// Same rules as registration: JSON from a script, never a browser form or cross-origin page.
async function apiBody(req, allowed, required) {
    if (req.headers.origin || !/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '')) {
        throw new HttpError(400, 'Send JSON from a provisioning client.');
    }
    let input;
    try {
        input = JSON.parse(await readBody(req));
    } catch (error) {
        if (error instanceof HttpError) throw error;
        throw new HttpError(400, 'Invalid JSON.');
    }
    return apiObject(input, allowed, required);
}

function gatewayApiRecord(gateway, groups) {
    const report = addressReports.get(gateway.id);
    return {
        ...gatewayStatusRecord(gateway), name: gateway.name, label: gatewayLabel(gateway), accessTags: gateway.accessTags ?? [],
        enrollmentTags: gateway.enrollmentTags ?? null,
        webHost: gateway.webHost, webPort: gateway.webPort, webHttpsPort: gateway.webHttpsPort ?? null,
        browserPort: gateway.browserPort, webTunnelPort: gateway.webTunnelPort, sshTunnelPort: gateway.sshTunnelPort,
        reportRelayPort: gateway.reportRelayPort ?? null, sshFingerprint: gateway.sshFingerprint,
        tunnelPublicKey: gateway.tunnelPublicKey ?? null, hostname: gateway.hostname ?? null,
        publicIpv4: gateway.publicIpv4 ?? null, publicIpv6: gateway.publicIpv6 ?? null,
        publicIpv4ObservedAt: isoTime(gateway.publicIpv4ObservedAt), publicIpv6ObservedAt: isoTime(gateway.publicIpv6ObservedAt),
        publicIpv4Current: publicIpIsCurrent(gateway.publicIpv4, gateway.publicIpv4ObservedAt),
        publicIpv6Current: publicIpIsCurrent(gateway.publicIpv6, gateway.publicIpv6ObservedAt),
        interfaceIp: report ? { ip: report.ip, current: Date.now() - report.receivedAt < reportFreshness } : null,
        webCertificateFingerprint: gateway.webCertificateFingerprint ?? null, webCertificateTrust: gateway.webCertificateTrust ?? null,
        relayKeyRemovalPending: Boolean(gateway.relayKeyRemovalPending),
        olderRegistrations: olderRegistrations(gateway, groups).map(entry => entry.id)
    };
}

function apiGateway(id) {
    const gateway = findGateway(id);
    if (!gateway) throw new HttpError(404, 'Gateway not found.');
    return gateway;
}

function listGatewaysApi(req, res, match, caller, url) {
    const query = (url.searchParams.get('q') || '').trim().toLowerCase();
    if (query.length > 256) return json(res, 400, { error: 'Use at most 256 characters in q.' });
    const pageNumber = paginationPage(url);
    const matches = gateways.filter(gateway => !query || [gateway.id, gateway.name, gateway.label, gateway.hostname, gateway.webHost,
        gateway.publicIpv4, gateway.publicIpv6, addressReports.get(gateway.id)?.ip,
        ...(gateway.accessTags ?? []), ...(gateway.enrollmentTags ?? [])]
        .some(value => typeof value === 'string' && value.toLowerCase().includes(query)))
        .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    const groups = deviceGroups();
    const slice = matches.slice(pageNumber * apiPageSize, (pageNumber + 1) * apiPageSize);
    return json(res, 200, { gateways: slice.map(gateway => gatewayApiRecord(gateway, groups)), page: pageNumber,
        total: matches.length, more: matches.length > (pageNumber + 1) * apiPageSize });
}

function getGatewayApi(req, res, match) {
    return json(res, 200, gatewayApiRecord(apiGateway(match[1])));
}

async function updateGatewayApi(req, res, match, caller) {
    const input = await apiBody(req, ['label', 'accessTags']);
    if (!Object.keys(input).length) return json(res, 400, { error: 'Provide label or accessTags.' });
    const gateway = apiGateway(match[1]);
    if (gateway.revoked && Object.hasOwn(input, 'label')) return json(res, 409, { error: 'The gateway is unregistered.' });
    const result = updateGatewaySettings(gateway, input, caller.actor);
    return apiResult(res, result, gatewayApiRecord(gateway));
}

async function changeGatewayAccessTagsApi(req, res, match, caller) {
    const { accessTags } = await apiBody(req, ['accessTags'], ['accessTags']);
    const gateway = apiGateway(match[1]);
    const tags = changeAccessTags(gateway.accessTags ?? [], accessTags, req.method === 'POST');
    const result = updateGatewaySettings(gateway, { accessTags: tags }, caller.actor);
    return apiResult(res, result, gatewayApiRecord(gateway));
}

async function unregisterGatewayApi(req, res, match, caller) {
    return apiResult(res, await unregisterGateway(match[1], caller.actor));
}

// Profiles without a registered gateway are deleted through the profiles scope instead.
async function removeGatewayApi(req, res, match, caller) {
    apiGateway(match[1]);
    return apiResult(res, await removeGateway(match[1], caller.actor));
}

async function cleanupGatewayApi(req, res, match, caller) {
    const outcomes = await cleanupOlderRegistrations(apiGateway(match[1]), caller.actor);
    return json(res, 200, { complete: outcomes.every(([, result]) => result === 'Removed'),
        results: outcomes.map(([id, result]) => ({ id, result })) });
}

function profileApiRecord(row) {
    return {
        id: row.id, name: row.name, webHost: row.web_host, webPort: row.web_port, browserPort: row.browser_port,
        webTunnelPort: row.web_tunnel_port, sshTunnelPort: row.ssh_tunnel_port, reportRelayPort: row.report_relay_port,
        webCaFile: row.web_ca_file || null, tokenSet: Boolean(row.token_hash), registered: Boolean(findEnrollmentGateway(row.id)),
        accessTags: readAccessTags(row.access_tags)
    };
}

function listProfilesApi(req, res, match, caller, url) {
    const pageNumber = paginationPage(url);
    const rows = store.db.prepare('SELECT * FROM enrollment_profiles ORDER BY id LIMIT ? OFFSET ?')
        .all(apiPageSize + 1, pageNumber * apiPageSize);
    return json(res, 200, { profiles: rows.slice(0, apiPageSize).map(profileApiRecord), page: pageNumber, more: rows.length > apiPageSize });
}

function apiProfileRow(id) {
    return store.db.prepare('SELECT * FROM enrollment_profiles WHERE id = ?').get(id);
}

function getProfileApi(req, res, match) {
    const row = apiProfileRow(match[1]);
    return row ? json(res, 200, profileApiRecord(row)) : json(res, 404, { error: 'Profile not found.' });
}

const profileFields = ['name', 'webHost', 'webPort', 'browserPort', 'webTunnelPort', 'sshTunnelPort', 'reportRelayPort'];

async function saveProfileApi(req, res, match, caller) {
    const input = await apiBody(req, [...profileFields, 'webCaFile', 'accessTags'], profileFields);
    if (!label.test(match[1].toLowerCase())) return json(res, 400, { error: 'Use a valid gateway ID.' });
    const result = saveEnrollmentProfile(match[1], {
        ...input, name: typeof input.name === 'string' ? input.name.trim() : input.name,
        webHost: typeof input.webHost === 'string' ? input.webHost.trim().toLowerCase() : input.webHost,
        webCaFile: typeof input.webCaFile === 'string' ? input.webCaFile.trim() || undefined : input.webCaFile ?? undefined
    }, caller.actor);
    return apiResult(res, result, result.status < 400 ? profileApiRecord(apiProfileRow(match[1])) : undefined);
}

function deleteProfileApi(req, res, match, caller) {
    return apiResult(res, deleteEnrollmentProfile(match[1], caller.actor));
}

function downloadEnrollmentBundleApi(req, res, match, caller) {
    const filename = match[1];
    let bundle;
    try {
        bundle = readIndividualEnrollmentBundle(bundleDirectory, filename);
    } catch (error) {
        if (error.status !== 503) throw error;
        logError('enrollment', error);
        return json(res, 503, { error: error.message });
    }
    if (!bundle) return json(res, 404, { error: 'Individual enrollment bundle not found.' });
    logEvent('enrollment_bundle_downloaded', bundle.id, caller.actor, { detail: filename, source: req.socket.remoteAddress });
    return json(res, 200, { filename, encoding: 'base64', content: bundle.data.toString('base64') });
}

async function currentEnrollmentSettings() {
    const saved = store.db.prepare('SELECT * FROM enrollment_settings WHERE id = 1').get();
    const automatic = automaticSettings(store.db);
    return {
        listenHost: saved?.listen_host ?? null, port: saved?.port ?? null, tlsCertFile: saved?.tls_cert_file ?? null,
        tlsKeyFile: saved?.tls_key_file ?? null, enrollmentCaFile: saved?.enrollment_ca_file || null,
        relay: { platform: saved?.relay_platform ?? null, target: saved?.relay_target ?? null,
            hostPublicKeyFile: saved?.relay_host_public_key_file ?? null, auth: saved?.relay_auth === 'key' ? 'key' : 'password' },
        automatic: {
            enabled: Boolean(automatic.enabled), allowReenrollment: Boolean(automatic.allow_reenrollment),
            identityMode: automatic.identity_mode, interfaceName: automatic.interface_name,
            webHost: automatic.web_host, webPort: automatic.web_port, portStart: automatic.port_start, portEnd: automatic.port_end
        }
    };
}

async function getEnrollmentSettingsApi(req, res) {
    const settings = await currentEnrollmentSettings();
    const automatic = automaticSettings(store.db);
    const expired = automatic.token_expires_at && automatic.token_expires_at <= Date.now();
    settings.relay.portalPublicKey = (await ensureRelayKey(store)).public_key;
    settings.automatic.bundle = {
        active: Boolean(automatic.token_hash && !expired), expiresAt: isoTime(automatic.token_expires_at),
        accessTags: readAccessTags(automatic.access_tags)
    };
    return json(res, 200, { listenerRunning: Boolean(enrollment), ...settings });
}

const enrollmentSettingFields = ['listenHost', 'port', 'tlsCertFile', 'tlsKeyFile', 'enrollmentCaFile', 'relay', 'automatic'];
const relayFields = ['platform', 'target', 'hostPublicKeyFile', 'auth', 'password', 'portalPublicKey'];
const automaticFields = ['enabled', 'allowReenrollment', 'identityMode', 'interfaceName', 'webHost', 'webPort', 'portStart', 'portEnd', 'bundle'];

// Partial update: omitted fields keep their saved values, and the relay password is write-only.
async function updateEnrollmentSettingsApi(req, res, match, caller) {
    const input = await apiBody(req, [...enrollmentSettingFields, 'listenerRunning']);
    const current = await currentEnrollmentSettings();
    const relay = apiObject(input.relay ?? {}, relayFields);
    const automatic = input.automatic === undefined ? undefined : apiObject(input.automatic, automaticFields);
    const { portalPublicKey: _key, ...relayChanges } = relay;
    const { bundle: _bundle, ...automaticChanges } = automatic || {};
    const merged = {
        ...current, ...Object.fromEntries(enrollmentSettingFields.filter(key => Object.hasOwn(input, key) && key !== 'relay' &&
            key !== 'automatic').map(key => [key, input[key]])),
        relay: { ...current.relay, ...relayChanges },
        automatic: automatic && { ...current.automatic, ...automaticChanges }
    };
    if (!['key', 'password'].includes(merged.relay.auth)) return json(res, 400, { error: 'relay.auth must be key or password.' });
    if (merged.relay.password !== undefined && typeof merged.relay.password !== 'string') {
        return json(res, 400, { error: 'relay.password must be a string.' });
    }
    if (merged.automatic) merged.automatic.webHost = typeof merged.automatic.webHost === 'string' ?
        merged.automatic.webHost.trim().toLowerCase() : merged.automatic.webHost;
    if (!merged.automatic) delete merged.automatic;
    merged.enrollmentCaFile ??= '';
    const result = await saveEnrollmentSettings(merged, caller.actor);
    if (result.status !== 204) return json(res, result.status, { error: result.error });
    return getEnrollmentSettingsApi(req, res);
}

function revokeAutomaticBundleApi(req, res, match, caller) {
    revokeAutomaticBundle(caller.actor);
    return noContent(res);
}

async function saveAutomaticBundleApi(req, res, match, caller) {
    const input = await apiBody(req, ['secret', 'filename', 'origin', 'validityDays', 'accessTags'], ['secret', 'filename', 'origin']);
    if (typeof input.filename !== 'string' || !input.filename.trim() || typeof input.origin !== 'string' || !input.origin.trim()) {
        throw new HttpError(400, 'Provide a bundle filename and the enrollment HTTPS origin.');
    }
    const record = await saveAutomaticBundle(input, caller.actor, () => Boolean(apiCaller(req, 'enrollment')));
    return json(res, 201, record);
}

function alertsApiRecord() {
    const { webhookTokenSet, smtpPasswordSet, ...settings } = alerts.settings();
    return { ...settings, webhook: { ...settings.webhook, tokenSet: webhookTokenSet },
        email: { ...settings.email, passwordSet: smtpPasswordSet } };
}

function getAlertsApi(req, res) {
    return json(res, 200, alertsApiRecord());
}

// Partial update. Secrets are write-only: a string sets them, null removes them, and omitting them keeps them.
async function updateAlertsApi(req, res, match, caller) {
    const input = await apiBody(req, ['tunnelDownMinutes', 'webhook', 'syslog', 'email']);
    const current = alerts.settings();
    const webhook = apiObject(input.webhook ?? {}, ['url', 'events', 'token', 'tokenSet']);
    const syslog = apiObject(input.syslog ?? {}, ['host', 'port', 'protocol', 'events']);
    const email = apiObject(input.email ?? {}, ['host', 'port', 'security', 'user', 'from', 'to', 'events', 'password', 'passwordSet']);
    const choices = { events: ['none', 'tunnel', 'all'], protocol: ['udp', 'tcp', 'tls'], security: ['starttls', 'tls', 'none'] };
    for (const [section, values] of Object.entries({ webhook, syslog, email })) {
        for (const [key, allowed] of Object.entries(choices)) {
            if (values[key] !== undefined && !allowed.includes(values[key])) {
                return json(res, 400, { error: section + '.' + key + ' must be one of ' + allowed.join(', ') + '.' });
            }
        }
        for (const key of ['url', 'host', 'user', 'from', 'to']) {
            if (values[key] !== undefined && typeof values[key] !== 'string') return json(res, 400, { error: section + '.' + key + ' must be a string.' });
        }
        for (const key of ['port']) {
            if (values[key] !== undefined && !Number.isInteger(values[key])) return json(res, 400, { error: section + '.' + key + ' must be an integer.' });
        }
    }
    for (const [name, value] of [['webhook.token', webhook.token], ['email.password', email.password]]) {
        if (value !== undefined && value !== null && typeof value !== 'string') return json(res, 400, { error: name + ' must be a string or null.' });
    }
    if (input.tunnelDownMinutes !== undefined && !Number.isInteger(input.tunnelDownMinutes)) {
        return json(res, 400, { error: 'tunnelDownMinutes must be an integer.' });
    }
    const { token, tokenSet: _tokenSet, ...webhookChanges } = webhook;
    const { password, passwordSet: _passwordSet, ...emailChanges } = email;
    // A stored secret is only ever sent to the destination it was entered for, so a new destination needs it again.
    const moved = (changes, saved, keys) => keys.some(key => changes[key] !== undefined && changes[key] !== saved[key]);
    if (current.webhookTokenSet && token === undefined && moved(webhookChanges, current.webhook, ['url'])) {
        return json(res, 400, { error: 'Send webhook.token again, or null to remove it, when changing the webhook URL.' });
    }
    if (current.smtpPasswordSet && password === undefined && moved(emailChanges, current.email, ['host', 'port', 'security', 'user'])) {
        return json(res, 400, { error: 'Send email.password again, or null to remove it, when changing the SMTP server or user.' });
    }
    try {
        await alerts.save({
            tunnelDownMinutes: input.tunnelDownMinutes ?? current.tunnelDownMinutes,
            webhook: { ...current.webhook, ...webhookChanges }, syslog: { ...current.syslog, ...syslog },
            email: { ...current.email, ...emailChanges }
        }, { webhookToken: token || undefined, clearWebhookToken: token === null,
            smtpPassword: password || undefined, clearSmtpPassword: password === null });
    } catch (error) {
        if (!(error instanceof AlertError)) logError('alerts', error);
        return json(res, 400, { error: error instanceof AlertError ? error.message : 'Could not save the alert settings.' });
    }
    logEvent('alert_settings_changed', undefined, caller.actor);
    return json(res, 200, alertsApiRecord());
}

async function testAlertsApi(req, res, match, caller) {
    return json(res, 200, { results: await alerts.test(caller.actor) });
}

function auditApi(req, res, match, caller, url) {
    const filter = name => (url.searchParams.get(name) || '').trim().slice(0, 64);
    const pageNumber = paginationPage(url);
    const { rows, more } = audit.page({ actor: filter('actor'), gatewayId: filter('gateway'), event: filter('event'), page: pageNumber });
    return json(res, 200, { entries: rows.map(row => ({ id: row.id, at: isoTime(row.at), event: row.event, actor: row.actor,
        gatewayId: row.gateway_id, detail: row.detail, source: row.source })), page: pageNumber, more });
}

function tokenApiRecord(row) {
    return { id: row.id, name: row.name, scopes: row.scopes, createdAt: isoTime(row.created_at), createdBy: row.created_by,
        expiresAt: isoTime(row.expires_at), lastUsedAt: isoTime(row.last_used_at) };
}

function listTokensApi(req, res) {
    return json(res, 200, { tokens: apiTokens.list().map(tokenApiRecord) });
}

// A token can only create tokens with a subset of its own scopes that expire no later than itself.
async function createTokenApi(req, res, match, caller) {
    const input = await apiBody(req, ['name', 'scopes', 'validityDays'], ['name', 'scopes', 'validityDays']);
    if (!Array.isArray(input.scopes) || !input.scopes.every(scope => typeof scope === 'string')) {
        return json(res, 400, { error: 'scopes must be an array of scope names.' });
    }
    const { validityDays } = input;
    if (!Number.isInteger(validityDays) || validityDays < 1 || validityDays > 365) {
        return json(res, 400, { error: 'validityDays must be an integer from 1 to 365.' });
    }
    if (input.scopes.some(scope => apiScopes.includes(scope) && !caller.scopes.includes(scope))) {
        return json(res, 403, { error: 'A token can only grant scopes it holds itself.' });
    }
    if (caller.expiresAt && Date.now() + validityDays * 86400000 > caller.expiresAt) {
        return json(res, 403, { error: 'A token cannot be valid for longer than the token that creates it.' });
    }
    const result = apiTokens.create(input.name, input.scopes, caller.actor, validityDays);
    if (result.status !== 201) return json(res, result.status, { error: result.error });
    logEvent('api_token_created', undefined, caller.actor, { detail: result.name });
    const created = apiTokens.list().find(row => row.name === result.name);
    return json(res, 201, { ...tokenApiRecord(created), token: result.secret });
}

function revokeTokenApi(req, res, match, caller) {
    const result = apiTokens.revoke(match[1]);
    if (result.status === 204) logEvent('api_token_revoked', undefined, caller.actor, { detail: result.name });
    return apiResult(res, result);
}

function userApiRecord(user) {
    return {
        username: user.username, role: user.role, effectiveRole: user.effectiveRole, enabled: Boolean(user.enabled), mfa: Boolean(user.mfa),
        accessTags: user.accessTags, groups: portalGroups.groupsForUser(user.username)
    };
}

function apiUser(username) {
    const user = auth.getUser(normalizeUsername(username));
    if (!user) throw new HttpError(404, 'User not found.');
    return { ...user, mfa: auth.mfaEnabled(user.username) };
}

function listUsersApi(req, res) {
    return json(res, 200, { users: auth.listUsers().map(userApiRecord) });
}

function getUserApi(req, res, match) {
    return json(res, 200, userApiRecord(apiUser(match[1])));
}

async function createUserApi(req, res, match, caller) {
    const input = await apiBody(req, ['username', 'password', 'role', 'accessTags'], ['username', 'password', 'role']);
    const result = await portalUserAction('create', input.username, input, caller.actor);
    return apiResult(res, result, result.status < 400 ? userApiRecord(apiUser(result.username)) : undefined);
}

async function updateUserApi(req, res, match, caller) {
    const input = await apiBody(req, ['role', 'enabled', 'accessTags']);
    if (input.enabled !== undefined && typeof input.enabled !== 'boolean') return json(res, 400, { error: 'enabled must be a boolean.' });
    if (input.role !== undefined && !userRoles.includes(input.role)) {
        return json(res, 400, { error: 'role must be admin or operator.' });
    }
    const user = apiUser(match[1]);
    if (!Object.keys(input).length) return json(res, 200, userApiRecord(user));
    const result = auth.updateUser(user.username, caller.actor, input);
    if (result.status >= 400) return apiResult(res, result);
    const changedRole = input.role !== undefined && input.role !== user.role;
    const changedEnabled = input.enabled !== undefined && input.enabled !== Boolean(user.enabled);
    if (changedRole || changedEnabled) sessions.invalidate(user.username);
    if (changedRole || changedEnabled || input.accessTags !== undefined) checkActiveGatewayConnections();
    const auditDetail = { detail: user.username };
    if (changedRole) logEvent('portal_user_role', undefined, caller.actor, auditDetail);
    if (changedEnabled) logEvent(input.enabled ? 'portal_user_enable' : 'portal_user_disable', undefined, caller.actor, auditDetail);
    if (input.accessTags !== undefined) logEvent('portal_user_access_tags', undefined, caller.actor, auditDetail);
    return getUserApi(req, res, match);
}

async function changeUserAccessTagsApi(req, res, match, caller) {
    const { accessTags } = await apiBody(req, ['accessTags'], ['accessTags']);
    const action = req.method === 'POST' ? 'add-access-tags' : 'remove-access-tags';
    const result = await portalUserAction(action, match[1], { accessTags }, caller.actor);
    return result.status === 204 ? getUserApi(req, res, match) : apiResult(res, result);
}

async function resetUserPasswordApi(req, res, match, caller) {
    const input = await apiBody(req, ['password'], ['password']);
    return apiResult(res, await portalUserAction('reset', match[1], input, caller.actor));
}

const userActionApi = action => async (req, res, match, caller) => apiResult(res, await portalUserAction(action, match[1], {}, caller.actor));

function listGroupsApi(req, res, match, caller, url) {
    const page = paginationPage(url);
    const groups = portalGroups.list(apiPageSize + 1, page * apiPageSize);
    return json(res, 200, { groups: groups.slice(0, apiPageSize), page, more: groups.length > apiPageSize });
}

function getGroupApi(req, res, match) {
    return json(res, 200, portalGroups.require(match[1]));
}

function createPortalGroup(input, actor) {
    const group = portalGroups.create(input);
    logEvent('portal_group_created', undefined, actor, { detail: group.name });
    return group;
}

function updatePortalGroup(name, input, actor) {
    const group = portalGroups.update(name, input);
    if (input.accessTags !== undefined || input.role !== undefined) checkActiveGatewayConnections();
    logEvent('portal_group_updated', undefined, actor, { detail: group.name });
    return group;
}

function deletePortalGroup(name, actor) {
    portalGroups.delete(name);
    checkActiveGatewayConnections();
    logEvent('portal_group_deleted', undefined, actor, { detail: normalizeUsername(name) });
}

function changePortalGroupTags(name, accessTags, add, actor) {
    const group = portalGroups.changeTags(name, accessTags, add);
    if (!add) checkActiveGatewayConnections();
    logEvent('portal_group_access_tags_changed', undefined, actor, { detail: group.name });
    return group;
}

function changePortalGroupMembers(name, members, add, actor) {
    portalGroups.changeMembers(name, members, add);
    if (!add) checkActiveGatewayConnections();
    logEvent(add ? 'portal_group_members_added' : 'portal_group_members_removed', undefined, actor,
        { detail: normalizeUsername(name) });
}

function requireGroupRoleScope(caller, ...roles) {
    if (roles.includes('admin') && !caller.scopes.includes('users')) {
        throw new HttpError(403, 'Administrator group changes require both groups and users scopes.');
    }
}

async function createGroupApi(req, res, match, caller) {
    const input = await apiBody(req, ['name', 'accessTags', 'role'], ['name']);
    requireGroupRoleScope(caller, input.role);
    return json(res, 201, createPortalGroup(input, caller.actor));
}

async function updateGroupApi(req, res, match, caller) {
    const input = await apiBody(req, ['name', 'accessTags', 'role']);
    if (!Object.keys(input).length) throw new HttpError(400, 'Provide name, accessTags or role.');
    requireGroupRoleScope(caller, portalGroups.require(match[1]).role, input.role);
    return json(res, 200, updatePortalGroup(match[1], input, caller.actor));
}

function deleteGroupApi(req, res, match, caller) {
    requireGroupRoleScope(caller, portalGroups.require(match[1]).role);
    deletePortalGroup(match[1], caller.actor);
    return noContent(res);
}

async function changeGroupAccessTagsApi(req, res, match, caller) {
    const { accessTags } = await apiBody(req, ['accessTags'], ['accessTags']);
    requireGroupRoleScope(caller, portalGroups.require(match[1]).role);
    const group = changePortalGroupTags(match[1], accessTags, req.method === 'POST', caller.actor);
    return json(res, 200, group);
}

async function groupMembersApi(req, res, match, caller, url) {
    const name = match[1];
    const page = req.method === 'GET' ? paginationPage(url) : 0;
    if (req.method !== 'GET') {
        const { members } = await apiBody(req, ['members'], ['members']);
        requireGroupRoleScope(caller, portalGroups.require(name).role);
        changePortalGroupMembers(name, members, req.method === 'POST', caller.actor);
    }
    const members = portalGroups.members(name, apiPageSize + 1, page * apiPageSize);
    return json(res, 200, { members: members.slice(0, apiPageSize), page, more: members.length > apiPageSize });
}

// [path pattern, { method: [scope, handler] }]. A null scope means the handler authorizes the request itself.
const apiGatewayId = '([A-Za-z0-9-]{1,63})';
const apiUsername = '([A-Za-z0-9._-]{1,64})';
const apiRoutes = [
    [/^\/api\/gateways\/status$/, { GET: ['status', (req, res) => json(res, 200, { gateways: gateways.map(gatewayStatusRecord) })] }],
    [/^\/api\/gateways$/, { GET: ['gateways', listGatewaysApi], POST: [null, registerGateway] }],
    [new RegExp('^/api/gateways/' + apiGatewayId + '$'),
        { GET: ['gateways', getGatewayApi], PATCH: ['gateways', updateGatewayApi], DELETE: ['unregister', unregisterGatewayApi] }],
    [new RegExp('^/api/gateways/' + apiGatewayId + '/access-tags$'),
        { POST: ['gateways', changeGatewayAccessTagsApi], DELETE: ['gateways', changeGatewayAccessTagsApi] }],
    [new RegExp('^/api/gateways/' + apiGatewayId + '/remove$'), { POST: ['gateways', removeGatewayApi] }],
    [new RegExp('^/api/gateways/' + apiGatewayId + '/cleanup$'), { POST: ['gateways', cleanupGatewayApi] }],
    [/^\/api\/enrollment\/profiles$/, { GET: ['profiles', listProfilesApi] }],
    [new RegExp('^/api/enrollment/profiles/' + apiGatewayId + '$'),
        { GET: ['profiles', getProfileApi], PUT: ['profiles', saveProfileApi], DELETE: ['profiles', deleteProfileApi] }],
    [/^\/api\/enrollment\/bundles\/([^/]+)$/, { GET: ['bundles', downloadEnrollmentBundleApi] }],
    [/^\/api\/enrollment\/settings$/, { GET: ['enrollment', getEnrollmentSettingsApi], PATCH: ['enrollment', updateEnrollmentSettingsApi] }],
    [/^\/api\/enrollment\/automatic\/bundle$/, { POST: ['enrollment', saveAutomaticBundleApi] }],
    [/^\/api\/enrollment\/automatic\/revoke$/, { POST: ['enrollment', revokeAutomaticBundleApi] }],
    [/^\/api\/alerts$/, { GET: ['alerts', getAlertsApi], PATCH: ['alerts', updateAlertsApi] }],
    [/^\/api\/alerts\/test$/, { POST: ['alerts', testAlertsApi] }],
    [/^\/api\/audit$/, { GET: ['audit', auditApi] }],
    [/^\/api\/tokens$/, { GET: ['tokens', listTokensApi], POST: ['tokens', createTokenApi] }],
    [/^\/api\/tokens\/([0-9a-f-]{36})$/, { DELETE: ['tokens', revokeTokenApi] }],
    [/^\/api\/users$/, { GET: ['users', listUsersApi], POST: ['users', createUserApi] }],
    [new RegExp('^/api/users/' + apiUsername + '$'),
        { GET: ['users', getUserApi], PATCH: ['users', updateUserApi], DELETE: ['users', userActionApi('delete')] }],
    [new RegExp('^/api/users/' + apiUsername + '/access-tags$'),
        { POST: ['users', changeUserAccessTagsApi], DELETE: ['users', changeUserAccessTagsApi] }],
    [new RegExp('^/api/users/' + apiUsername + '/password$'), { PUT: ['users', resetUserPasswordApi] }],
    [new RegExp('^/api/users/' + apiUsername + '/mfa$'), { DELETE: ['users', userActionApi('reset-mfa')] }],
    [new RegExp('^/api/users/' + apiUsername + '/sessions$'), { DELETE: ['users', userActionApi('signout')] }],
    [/^\/api\/groups$/, { GET: ['groups', listGroupsApi], POST: ['groups', createGroupApi] }],
    [new RegExp('^/api/groups/' + apiUsername + '$'),
        { GET: ['groups', getGroupApi], PATCH: ['groups', updateGroupApi], DELETE: ['groups', deleteGroupApi] }],
    [new RegExp('^/api/groups/' + apiUsername + '/access-tags$'),
        { POST: ['groups', changeGroupAccessTagsApi], DELETE: ['groups', changeGroupAccessTagsApi] }],
    [new RegExp('^/api/groups/' + apiUsername + '/members$'),
        { GET: ['groups', groupMembersApi], POST: ['groups', groupMembersApi], DELETE: ['groups', groupMembersApi] }]
];

async function provisioningApi(req, res, url) {
    let match;
    const route = apiRoutes.find(([pattern]) => (match = pattern.exec(url.pathname)));
    if (!route) return json(res, 404, { error: 'Unknown provisioning API endpoint.' });
    const methods = route[1];
    if (!Object.hasOwn(methods, req.method)) {
        securityHeaders(res);
        res.setHeader('Allow', Object.keys(methods).join(', '));
        return json(res, 405, { error: 'Use ' + Object.keys(methods).join(' or ') + '.' });
    }
    const [scope, handler] = methods[req.method];
    if (!scope) return handler(req, res);
    const caller = apiCaller(req, scope);
    if (!caller) return json(res, 401, { error: 'Invalid token or missing ' + scope + ' scope.' });
    try {
        return await handler(req, res, match, caller, url);
    } catch (error) {
        if (!(error instanceof HttpError) || res.headersSent) throw error;
        return json(res, error.status, { error: error.message });
    }
}

// The provisioning API listens only on loopback. It is never served through the public reverse proxy.
function startApiServer() {
    const hosts = new Set(['127.0.0.1:' + apiPort, 'localhost:' + apiPort]);
    return http.createServer({ ...serverOptions }, (req, res) => {
        if (!hosts.has(req.headers.host)) return res.writeHead(421).end();
        let url;
        try {
            url = new URL(req.url, 'http://localhost:' + apiPort);
        } catch {
            return json(res, 400, { error: 'Invalid request URL.' });
        }
        provisioningApi(req, res, url).catch(error => requestFailure(error, req, res));
    }).listen(apiPort, '127.0.0.1', () => console.log('Provisioning API at http://localhost:' + apiPort));
}

function mfaPage(res, message = '', status = 200) {
    return page(res, '<section class="auth-card"><h1>Gateway Access</h1><p class="lead">Two-step verification</p>' +
        notice(escape(message), 'error') +
        '<form method="post" action="/login/mfa"><label class="field">Verification code' +
        '<input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" autofocus required>' +
        '<span class="hint">Enter the 6-digit code from your authenticator app.</span></label>' +
        '<button class="block">Verify</button></form>' +
        '<p class="muted small"><a href="/">Start over</a></p></section>', status, { title: 'Two-step verification', bodyClass: 'auth' });
}

async function signIn(req, res) {
    const fields = await form(req);
    const source = clientSource(req);
    const username = normalizeUsername(fields.get('username')) || undefined;
    const version = sessions.version(username);
    const result = await auth.authenticate(fields.get('username'), fields.get('password'), source);
    if (version !== sessions.version(username)) {
        return loginPage(res, 'Your sign-in expired. Sign in again.', 401, username);
    }
    if (result.status !== 200) {
        logEvent('portal_login_failed', undefined, username, { source });
        // Access Control Policy: a generic message that does not say which field was wrong.
        return loginPage(res, result.status === 401 ? 'Invalid username or password.' : 'Sign-in temporarily unavailable. Try again later.',
            result.status, username);
    }
    if (result.mfa) {
        const key = sessions.startPending(result.user.username, version);
        setCookie(res, loginCookie, key, 'Strict', 300);
        return mfaPage(res);
    }
    newSession(res, result.user, req, requireMfa ? { mfaSetupRequired: true } : {});
    logEvent('portal_login_succeeded', undefined, result.user.username, { source });
    return redirect(res, requireMfa ? '/password?mfa=required' : '/');
}

async function verifySignIn(req, res) {
    const fields = await form(req);
    const key = cookie(req, loginCookie);
    const pending = sessions.pending(key);
    const active = () => pending && sessions.pending(key) === pending;
    const expired = () => {
        sessions.endPending(key);
        setCookie(res, loginCookie, '', 'Strict', 0);
        return loginPage(res, 'Your sign-in expired. Sign in again.', 401);
    };
    if (!active()) return expired();
    const source = clientSource(req);
    const result = await auth.verifyMfa(pending.username, fields.get('code'), source, active);
    if (!active()) return expired();
    if (result.status !== 200) {
        logEvent('portal_mfa_failed', undefined, pending.username, { source });
        if (++pending.attempts >= 5 || result.status === 429) {
            sessions.endPending(key);
            return loginPage(res, 'Too many verification attempts. Sign in again later.', 429);
        }
        return mfaPage(res, 'Invalid verification code.', 401);
    }
    sessions.endPending(key);
    setCookie(res, loginCookie, '', 'Strict', 0);
    newSession(res, result.user, req);
    logEvent('portal_login_succeeded', undefined, result.user.username, { source, detail: 'two-step verification' });
    return redirect(res, '/');
}

async function portal(req, res) {
    securityHeaders(res);
    if (!remoteAccess && req.headers.host === '127.0.0.1:' + portalPort && ['GET', 'HEAD'].includes(req.method)) {
        return redirect(res, portalOrigin + '/');
    }
    if (req.headers.host !== portalHost) return res.writeHead(421).end();
    const session = cookie(req, sessionCookie);
    let url;
    try {
        url = new URL(req.url, portalOrigin);
    } catch {
        throw new HttpError(400);
    }
    if (url.pathname.startsWith('/api/')) {
        // Never expose provisioning through the public reverse proxy; it has its own loopback port.
        if (remoteAccess) return json(res, 404, { error: 'Use the loopback provisioning API port (GATEWAY_API_PORT).' });
        return provisioningApi(req, res, url);
    }
    if (req.method === 'POST' && req.headers.origin !== portalOrigin) {
        return statusPage(res, 'Request denied', 'This form was not submitted from the portal. Open the portal and submit the form again.', 403);
    }
    if (req.method === 'GET' && assets.has(url.pathname)) {
        const [type, file] = assets.get(url.pathname);
        res.writeHead(200, { 'Content-Type': type });
        return pipeline(fs.createReadStream(file), res, error => {
            if (error) logError('portal_asset', error);
        });
    }
    if (!auth.hasUsers()) {
        if (req.method === 'POST' && url.pathname === '/setup') {
            const fields = await form(req);
            const result = await auth.setup(fields.get('token'), fields.get('password'), fields.get('confirmation'));
            if (result.status !== 201) return setupPage(res, result.error, result.status);
            removeSetupTokenFile();
            logEvent('portal_admin_initialized', undefined, 'admin', { source: clientSource(req) });
            return redirect(res, '/');
        }
        return setupPage(res);
    }
    if (req.method === 'POST' && url.pathname === '/setup') {
        return statusPage(res, 'Initial setup is already complete.', 'Sign in with an existing portal account.', 409,
            '<a class="button" href="/">Sign in</a>');
    }
    if (req.method === 'POST' && url.pathname === '/login') return signIn(req, res);
    if (req.method === 'POST' && url.pathname === '/login/mfa') return verifySignIn(req, res);
    const access = sessionAccess(session, true);
    if (!access) return loginPage(res);
    touch(session);
    const current = { ...sessions.get(session), ...access, key: session };
    if (current.mfaSetupRequired && !['/password', '/account/mfa', '/logout'].includes(url.pathname)) {
        return redirect(res, '/password?mfa=required');
    }
    const isAdmin = current.role === 'admin';
    res.portalUser = current;
    res.portalSection = /^\/(?:enrollment-|automatic-enrollment|api-tokens)/.test(url.pathname) ? 'enrollment' :
        url.pathname === '/users' ? 'users' : url.pathname === '/groups' ? 'groups' :
        url.pathname === '/audit' ? 'audit' : url.pathname === '/alerts' ? 'alerts' :
        /^\/(?:password|account\/)/.test(url.pathname) ? 'account' : 'gateways';
    const forbidden = () => statusPage(res, 'Administrator access required',
        'Your account can open gateway web UIs and SSH sessions, but only administrators can manage the portal.', 403);
    if (url.pathname === '/users') return isAdmin ? usersPage(req, res, current) : forbidden();
    if (url.pathname === '/groups') return isAdmin ? groupsPage(req, res, current, url) : forbidden();
    if (url.pathname === '/password') return passwordPage(req, res, current, url);
    if (url.pathname === '/account/mfa') return mfaSettings(req, res, current);
    if (url.pathname === '/account/sessions') return accountSessions(req, res, current);
    if (url.pathname === '/audit') return isAdmin ? auditPage(req, res, url) : forbidden();
    if (url.pathname === '/api-tokens') return isAdmin ? apiTokensPage(req, res, current) : forbidden();
    if (url.pathname === '/alerts') return isAdmin ? alertsPage(req, res, current) : forbidden();
    if (url.pathname === '/enrollment-bundles') return isAdmin ? bundleFilesPage(req, res, current) : forbidden();
    if (url.pathname === '/enrollment-settings') return isAdmin ? enrollmentSettingsPage(req, res, current) : forbidden();
    if (url.pathname === '/automatic-enrollment') return isAdmin ? automaticEnrollmentPage(req, res, current) : forbidden();
    if (url.pathname === '/enrollment-profiles') return isAdmin ? enrollmentProfilesPage(req, res, current, url) : forbidden();
    if (url.pathname === '/enrollment-tokens') return isAdmin ? enrollmentTokenPage(req, res, url, current) : forbidden();
    if (req.method === 'POST' && url.pathname === '/logout') {
        sessions.end(session);
        setCookie(res, sessionCookie, '', 'Strict', 0);
        logEvent('portal_logout', undefined, current.username);
        return redirect(res, '/');
    }
    const id = url.searchParams.get('id');
    if (url.pathname === '/gateway-label') return isAdmin ? saveGatewayLabel(req, res, findGateway(id), session) : forbidden();
    if (url.pathname === '/gateway-access-tags') {
        return isAdmin ? saveGatewayAccessTags(req, res, findGateway(id), current) : forbidden();
    }
    if (url.pathname === '/gateway') {
        if (!isAdmin) return forbidden();
        const gateway = findGateway(id);
        if (!gateway) return notFound(res);
        if (req.method !== 'GET') return res.writeHead(405, { Allow: 'GET' }).end();
        const message = url.searchParams.has('cleaned') ? 'Older registrations of this device were cleaned up.' :
            url.searchParams.has('tagsSaved') ? 'Gateway access tags saved.' : '';
        return gatewayManagePage(res, gateway, message);
    }
    if (url.pathname === '/gateway-remove') return isAdmin ? removeGatewayPage(req, res, url, id, current) : forbidden();
    if (url.pathname === '/gateway-cleanup') return isAdmin ? cleanupGatewayPage(req, res, id, current) : forbidden();
    if (url.pathname === '/unregister') {
        if (!isAdmin) return forbidden();
        const gateway = findGateway(id);
        if (!gateway) return notFound(res);
        if (req.method === 'GET') {
            const retry = gateway.revoked;
            return page(res, pageHead(retry ? 'Retry relay key removal' : 'Unregister gateway',
                escape(gatewayLabel(gateway)) + ' · <code>' + escape(gateway.id) + '</code>', '', ['/', 'Gateways']) +
                '<section class="panel narrow">' + (retry ?
                    '<p>Portal access for this gateway is already disabled. The portal will try again to remove its restricted tunnel key from the relay.</p>' :
                    '<p>Unregistering this gateway will:</p><ul><li>disable its web UI and SSH access in the portal,</li>' +
                    '<li>close any open web and SSH sessions,</li><li>remove its tunnel key from the relay (for enrolled gateways),</li>' +
                    '<li>stop the gateway connector at its next lease check.</li></ul>' +
                    notice('The gateway ID and ports stay reserved. Re-enrolling requires a fresh token or the global bundle.', 'warn')) +
                '<form method="post" action="/unregister?id=' + encodeURIComponent(gateway.id) + '" class="actions">' +
                '<button class="button ' + (retry ? '' : 'danger') + '">' + (retry ? 'Retry key removal' : 'Unregister gateway') + '</button>' +
                '<a class="button ghost" href="/">Cancel</a></form></section>');
        }
        if (req.method === 'POST') {
            const result = await unregisterGateway(id, current.username);
            if (result.status === 204) return redirect(res, '/?' + new URLSearchParams({ unregistered: gateway.id }));
            return statusPage(res, 'Gateway update incomplete', escape(result.error), result.status);
        }
    }
    const gateway = activeGateway(id);
    if (url.pathname === '/web-certificate') return isAdmin ? manageGatewayCertificate(req, res, gateway, session) : forbidden();
    if (req.method === 'POST' && url.pathname === '/web' && canOpenGateway(gateway, session)) {
        const destination = gatewayBrowserOrigin(gateway);
        if (!destination) {
            return statusPage(res, 'Gateway web access unavailable',
                'Ask the portal administrator to configure an isolated hostname for this gateway.', 503);
        }
        const certificateLink = '<a class="button" href="/web-certificate?id=' + encodeURIComponent(gateway.id) +
            '">HTTPS certificate</a><a class="button ghost" href="/">Return to gateways</a>';
        const trusted = !usesEnrollmentWebTrust(gateway) || await ensureEnrollmentWebTrust(gateway);
        if (!canOpenGateway(gateway, session)) return notFound(res);
        if (!trusted) {
            return statusPage(res, 'Gateway HTTPS unavailable',
                'The portal is waiting for the enrolled certificate to match the certificate on the live tunnel. Check that the gateway connector is online.',
                503, certificateLink);
        }
        if (gateway.caUnavailable) {
            return statusPage(res, 'Gateway HTTPS unavailable',
                'Install the configured CA file and restart the portal, or trust the gateway’s self-signed certificate.', 503, certificateLink);
        }
        const ticket = token();
        launches.set(ticket, { gateway, session, expires: Date.now() + 30000 });
        return redirect(res, destination + '/__portal_open?ticket=' + ticket);
    }
    if (req.method === 'GET' && url.pathname === '/ssh' && canOpenGateway(gateway, session)) {
        return page(res, '<div class="terminal-head"><a class="back" href="/">← Gateways</a><div class="terminal-bar">' +
            '<h1>SSH · ' + escape(gatewayLabel(gateway)) + ' <button type="button" class="help-button" id="ssh-help-open" ' +
            'aria-haspopup="dialog" aria-controls="ssh-help" title="About this SSH session">?<span class="sr-only">About this SSH session</span></button></h1>' +
            '<form id="ssh" class="inline-form"><label class="field"><span class="sr-only">Linux username</span>' +
            '<input name="username" placeholder="Linux username" autocomplete="username" spellcheck="false" required></label>' +
            '<label class="field"><span class="sr-only">Linux password</span>' +
            '<input name="password" type="password" placeholder="Linux password" autocomplete="current-password" required></label>' +
            '<button>Connect</button><p id="status" class="terminal-status" role="status">Not connected</p></form></div></div>' +
            '<dialog id="ssh-help" aria-labelledby="ssh-help-title"><h2 id="ssh-help-title">SSH · ' + escape(gatewayLabel(gateway)) + '</h2>' +
            '<p><code>' + escape(gateway.id) + '</code> · signs in with the gateway’s Linux account; the host key is verified against the registered fingerprint.</p>' +
            '<div class="actions"><button type="button" id="ssh-help-close">Close</button></div></dialog><div id="terminal"></div>' +
            '<link rel="stylesheet" href="/xterm.css"><script src="/xterm.js" defer></script><script src="/xterm-fit.js" defer></script><script src="/terminal.js" defer></script>',
            200, { title: 'SSH · ' + gatewayLabel(gateway), wide: true, bodyClass: 'terminal-page' });
    }
    if (req.method !== 'GET' || url.pathname !== '/') return notFound(res);
    const query = (url.searchParams.get('q') || '').trim();
    if (query.length > 256) return statusPage(res, 'Search too long', 'Use at most 256 characters.', 400);
    const requestedPage = /^[1-9]\d{0,6}$/.test(url.searchParams.get('page') || '') ? Number(url.searchParams.get('page')) : 1;
    const result = registry.search(query, requestedPage, isAdmin ? undefined : operatorAccessTags(current));
    const registered = result.ids.map(id => findGateway(id)).filter(Boolean);
    const unregisteredId = url.searchParams.get('unregistered');
    const unregistered = isAdmin && unregisteredId && findGateway(unregisteredId);
    const unregisteredNotice = unregistered?.revoked ? notice('Gateway <strong>' + escape(unregistered.id) +
        '</strong> was unregistered and disconnected. ' + (enrollment?.profiles.has(unregistered.id) ?
        '<a href="/enrollment-tokens?id=' + encodeURIComponent(unregistered.id) + '">Re-enroll it with a fresh token</a> when needed.' :
        'Re-enroll it with the global bundle when needed.'), 'success') : '';
    const pageLink = number => '/?' + new URLSearchParams({ q: query, page: String(number) });
    const navigation = '<nav class="gateway-pagination" aria-label="Gateway pages">' +
        (result.page > 1 ? '<a class="button ghost small" href="' + escape(pageLink(result.page - 1)) + '">← Previous</a> ' : '') +
        '<span>Page ' + result.page + ' of ' + result.pageCount + ' · ' + result.total + ' gateways</span>' +
        (result.page < result.pageCount ? ' <a class="button ghost small" href="' + escape(pageLink(result.page + 1)) + '">Next →</a>' : '') + '</nav>';
    const empty = query ?
        '<section class="panel empty"><p>No gateways match your search.</p><a class="button secondary" href="/">Clear search</a></section>' :
        isAdmin ? '<section class="panel empty"><h2>No gateways registered yet.</h2>' +
            '<p>Enroll your first gateway with the global reusable bundle or an individual token.</p><a class="button" href="/enrollment-settings">Set up enrollment</a></section>' :
        '<section class="panel empty"><h2>No gateways available.</h2>' +
            '<p>Ask an administrator to assign matching access tags to your account or group.</p></section>';
    page(res, pageHead('Gateways', query ? 'Results for “' + escape(query) + '”' :
        'Open a gateway’s web UI or an SSH terminal through its secure tunnel.',
        isAdmin ? '<a class="button secondary" href="/enrollment-settings">Enroll gateways</a>' : '') + unregisteredNotice +
        '<form method="get" action="/" class="gateway-search-form" role="search"><label class="field">Search gateways<input name="q" type="search" value="' + escape(query) +
        '" maxlength="256" placeholder="Label, gateway ID, hostname, IP or tag" autocomplete="off"></label>' +
        '<button>Search</button>' + (query ? '<a class="button ghost" href="/">Clear search</a>' : '') + '</form>' +
        (!registered.length ? empty : navigation +
        gatewayTable(registered, isAdmin) + (result.pageCount > 1 ? navigation : '')), 200,
        { title: 'Gateways', wide: true, formTargets: registered });
}

function loginPage(res, message = '', status = 200, username = '') {
    return page(res, '<section class="auth-card"><h1>Gateway Access</h1><p class="lead">Sign in to the portal</p>' +
        notice(escape(message), 'error') +
        '<form method="post" action="/login"><label class="field">Username' +
        '<input name="username" value="' + escape(username) + '" autocomplete="username" spellcheck="false" autocapitalize="none" required' +
        (username ? '' : ' autofocus') + '></label>' +
        '<label class="field">Password<input type="password" name="password" autocomplete="current-password" required' + (username ? ' autofocus' : '') +
        '></label><button class="block">Sign in</button></form>' +
        '<p class="muted small">Each gateway may ask for its own credentials after you open it.</p></section>', status,
        { title: 'Sign in', bodyClass: 'auth' });
}

function gatewayBrowserOrigin(gateway) {
    return remoteAccess ? remoteOrigins?.origin(gateway) : 'http://' + loopbackAddress(gateway) + ':' + gateway.browserPort;
}

function remoteGateway(host) {
    const route = remoteOrigins?.match(host);
    if (!route) return;
    const id = route.id || gateways.find(entry => entry.browserPort === route.browserPort)?.id;
    const gateway = activeGateway(id);
    if (gateway && gatewayBrowserOrigin(gateway) === 'https://' + host.toLowerCase()) return gateway;
}

function remoteRequestAllowed(req) {
    return !remoteAccess || req.headers['x-forwarded-proto'] === 'https';
}

const server = http.createServer({ ...serverOptions, requestTimeout: remoteAccess ? 120000 : serverOptions.requestTimeout }, (req, res) => {
    try {
        if (!remoteRequestAllowed(req)) return res.writeHead(400).end('HTTPS reverse proxy required.');
        const gateway = remoteGateway(req.headers.host);
        if (gateway) {
            if (!webProxies.has(gateway.id)) startWebProxy(gateway);
            const proxy = webProxies.get(gateway.id);
            proxy.track(req.socket);
            return proxy.server.emit('request', req, res);
        }
        portal(req, res).catch(error => requestFailure(error, req, res));
    } catch (error) {
        requestFailure(error, req, res);
    }
});
const terminalServer = new WebSocketServer({ noServer: true, maxPayload: 65536 });
server.on('upgrade', (req, socket, head) => {
    try {
        if (!remoteRequestAllowed(req)) return socket.destroy();
        const remote = remoteGateway(req.headers.host);
        if (remote) {
            if (!webProxies.has(remote.id)) startWebProxy(remote);
            const proxy = webProxies.get(remote.id);
            proxy.track(socket);
            return proxy.server.emit('upgrade', req, socket, head);
        }
        const url = new URL(req.url, portalOrigin);
        const gateway = activeGateway(url.searchParams.get('id'));
        const session = cookie(req, sessionCookie);
        if (req.headers.host !== portalHost || req.headers.origin !== portalOrigin ||
            url.pathname !== '/terminal' || !canOpenGateway(gateway, session)) return socket.destroy();
        const username = sessions.get(session).username;
        const userTerminals = [...terminalServer.clients].filter(client => client.portalUser === username).length;
        if (terminalServer.clients.size >= maxTerminals || userTerminals >= maxTerminalsPerUser) {
            logEvent('terminal_limit_reached', gateway.id, username);
            return socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        }
        touch(session);
        terminalServer.handleUpgrade(req, socket, head, ws => {
            ws.portalUser = username;
            ws.portalSession = session;
            if (!terminalSessions.has(gateway.id)) terminalSessions.set(gateway.id, new Set());
            const connections = terminalSessions.get(gateway.id);
            connections.add(ws);
            ws.once('close', () => {
                connections.delete(ws);
                if (!connections.size) terminalSessions.delete(gateway.id);
                logEvent('terminal_closed', gateway.id, sessions.get(session)?.username);
            });
            logEvent('terminal_opened', gateway.id, sessions.get(session)?.username);
            startTerminal(ws, gateway, session);
        });
    } catch (error) {
        logError('websocket_upgrade', error);
        socket.destroy();
    }
});

function validTerminalSize({ rows, cols }) {
    return Number.isInteger(rows) && rows >= 2 && rows <= 300 &&
        Number.isInteger(cols) && cols >= 2 && cols <= 500;
}

function startTerminal(ws, gateway, session) {
    const client = new Client();
    let shell;
    let started = false;
    let dimensions = { cols: 80, rows: 24 };
    const timeout = setTimeout(() => ws.close(1008, 'Login timed out'), 20000);
    const expiry = setInterval(() => {
        if (!canOpenGateway(gateway, session)) ws.close(1008, 'Gateway access ended');
    }, 1000);
    const close = reason => {
        if (ws.readyState === WebSocket.OPEN) ws.close(1011, reason);
    };
    ws.on('error', () => ws.terminate());
    ws.on('close', () => {
        clearTimeout(timeout);
        clearInterval(expiry);
        client.end();
    });
    client.on('error', error => {
        logError('terminal_ssh', error, gateway.id);
        close('SSH connection, credentials, or host key rejected');
    });
    client.on('close', () => {
        if (ws.readyState === WebSocket.OPEN) ws.close(1000, 'SSH disconnected');
    });
    client.on('ready', () => {
        logEvent('terminal_ssh_authenticated', gateway.id, sessions.get(session)?.username);
        client.shell({ term: 'xterm-256color', ...dimensions }, (err, stream) => {
        if (err) return close('Could not open remote shell');
        shell = stream;
        ws.send(JSON.stringify({ ready: true }));
        shell.on('data', data => {
            if (ws.readyState !== WebSocket.OPEN) return;
            shell.pause();
            ws.send(data, error => {
                if (error) ws.terminate();
                else shell.resume();
            });
        });
        shell.on('error', () => close('Remote shell failed'));
        shell.on('close', () => client.end());
        });
    });
    ws.on('message', raw => {
        try {
            if (!canOpenGateway(gateway, session)) return ws.close(1008, 'Gateway access ended');
            touch(session);
            const message = JSON.parse(raw.toString());
            if (!started) {
                if (typeof message.username !== 'string' || !message.username || message.username.length > 128 ||
                    typeof message.password !== 'string' || message.password.length > 1024) return close('Invalid credentials');
                started = true;
                if (validTerminalSize(message)) dimensions = { cols: message.cols, rows: message.rows };
                clearTimeout(timeout);
                return client.connect({
                    host: '127.0.0.1', port: gateway.sshTunnelPort, username: message.username,
                    password: message.password, readyTimeout: 10000, keepaliveInterval: 15000,
                    hostVerifier: key => 'SHA256:' + digest(key).toString('base64').replace(/=+$/, '') === gateway.sshFingerprint
                });
            }
            if (!shell) return;
            if (typeof message.input === 'string') {
                if (shell.writableLength > 262144) return close('SSH input buffer full');
                shell.write(message.input);
            }
            if (validTerminalSize(message)) {
                shell.setWindow(message.rows, message.cols, 0, 0);
            }
        } catch {
            close('Invalid terminal message');
        }
    });
}

function startWebProxy(gateway) {
    const origin = gatewayBrowserOrigin(gateway);
    const host = new URL(origin).host;
    const upstreamHost = () => gateway.webTrustedHost || gateway.webHost;
    const upstreamOrigin = () => 'https://' + upstreamHost() + ':' + gatewayHttpsPort(gateway);
    const target = 'https://127.0.0.1:' + gateway.webTunnelPort;
    const name = gatewayCookieName(gateway);
    const gatewayAgent = () => {
        const certificateHost = upstreamHost();
        const pin = gateway.webPin;
        const enrolledPin = Boolean(pin && gateway.webCertificateTrust === 'enrollment');
        return new https.Agent({
            servername: isIP(certificateHost) ? undefined : certificateHost, ca: gateway.ca,
            maxCachedSessions: pin ? 0 : undefined,
            checkServerIdentity: (_hostname, certificate) => {
                if (pin && (!certificate.raw || !timingSafeEqual(pin, digest(certificate.raw)))) {
                    return new Error('The gateway HTTPS certificate changed.');
                }
                // The authenticated enrollment fingerprint identifies Gaia certificates without hostname SANs.
                if (!enrolledPin) return checkServerIdentity(certificateHost, certificate);
            }
        });
    };
    let agent = gatewayAgent();
    const proxy = httpProxy.createProxyServer({ target, secure: true, ws: true, proxyTimeout: 30000 });
    function prepare(req) {
        const upstream = upstreamOrigin();
        req.headers.host = new URL(upstream).host;
        if (req.headers.origin === origin) req.headers.origin = upstream;
        if (req.headers.referer?.startsWith(origin + '/')) req.headers.referer = upstream + req.headers.referer.slice(origin.length);
        if (req.headers.cookie) {
            const pairs = req.headers.cookie.split(/;\s*/).filter(pair => pair && !portalCookiePattern.test(pair));
            if (pairs.length) req.headers.cookie = pairs.join('; ');
            else delete req.headers.cookie;
        }
        delete req.headers['x-forwarded-host'];
        delete req.headers['x-forwarded-proto'];
        delete req.headers['x-forwarded-for'];
    }
    proxy.on('proxyRes', response => {
        const location = response.headers.location;
        if (location) {
            const upstream = upstreamOrigin();
            const redirectUrl = URL.parse(location, upstream);
            if (redirectUrl?.origin === new URL(upstream).origin) {
                response.headers.location = origin + redirectUrl.pathname + redirectUrl.search + redirectUrl.hash;
            }
        }
        if (response.headers['set-cookie']) {
            response.headers['set-cookie'] = response.headers['set-cookie']
                .filter(value => !portalCookiePattern.test(value))
                .map(value => value.replace(/;\s*Domain\s*=[^;]*/gi, ''));
        }
    });
    proxy.on('error', (error, _req, stream) => {
        logError('gateway_https_proxy', error, gateway.id);
        if (typeof stream.writeHead !== 'function') return stream.destroy();
        if (stream.headersSent) return stream.destroy();
        stream.writeHead(502, { 'Content-Type': 'text/plain' }).end('Gateway HTTPS tunnel or certificate unavailable.');
    });
    const webRequests = new Map();
    const webUpgrades = new Map();
    const web = http.createServer({ ...serverOptions, requestTimeout: 120000 }, (req, res) => {
        if (req.headers.host?.toLowerCase() !== host) return res.writeHead(421).end();
        const url = new URL(req.url, origin);
        if (req.method === 'GET' && url.pathname === '/__portal_open') {
            const key = url.searchParams.get('ticket');
            const ticket = launches.get(key);
            if (!ticket || ticket.gateway !== gateway || ticket.expires <= Date.now() || !canOpenGateway(gateway, ticket.session)) {
                return res.writeHead(403).end('Open this gateway from the portal.');
            }
            launches.delete(key);
            const access = token();
            gateway.access.set(access, ticket.session);
            setCookie(res, name, access, 'Lax');
            res.setHeader('Referrer-Policy', 'no-referrer');
            return redirect(res, '/');
        }
        const accessSession = gateway.access.get(cookie(req, name));
        if (!canOpenGateway(gateway, accessSession)) return res.writeHead(403).end('Open this gateway from the portal.');
        // Working in the gateway web UI counts as portal activity for the idle timeout.
        touch(accessSession);
        if ((req.headers.origin && req.headers.origin !== origin) ||
            (req.headers['sec-fetch-site'] === 'cross-site' && !['GET', 'HEAD'].includes(req.method))) {
            return res.writeHead(403).end();
        }
        if (gateway.caUnavailable) return res.writeHead(503).end();
        webRequests.set(res, accessSession);
        res.once('close', () => webRequests.delete(res));
        prepare(req);
        proxy.web(req, res, { agent });
    });
    web.on('upgrade', (req, socket, head) => {
        const session = gateway.access.get(cookie(req, name));
        if (gateway.caUnavailable || req.headers.host?.toLowerCase() !== host || req.headers.origin !== origin ||
            !canOpenGateway(gateway, session)) return socket.destroy();
        touch(session);
        const expiry = setInterval(() => { if (!canOpenGateway(gateway, session)) socket.destroy(); }, 1000);
        webUpgrades.set(socket, session);
        socket.once('close', () => {
            clearInterval(expiry);
            webUpgrades.delete(socket);
        });
        prepare(req);
        proxy.ws(req, socket, head, { agent });
    });
    gateway.access ||= new Map();
    const sockets = new Set();
    function track(socket) {
        if (sockets.has(socket)) return;
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
    }
    web.on('connection', track);
    web.once('close', () => {
        agent.destroy();
        if (webProxies.get(gateway.id)?.server === web) webProxies.delete(gateway.id);
    });
    webProxies.set(gateway.id, {
        server: web, sockets, track,
        closeUnauthorizedConnections() {
            for (const [res, session] of webRequests) {
                if (!canOpenGateway(gateway, session)) res.destroy();
            }
            for (const [socket, session] of webUpgrades) {
                if (!canOpenGateway(gateway, session)) socket.destroy();
            }
        },
        refreshAgent() {
            agent.destroy();
            agent = gatewayAgent();
        },
        shutdown() {
            if (web.listening) web.close();
            else {
                agent.destroy();
                if (webProxies.get(gateway.id)?.server === web) webProxies.delete(gateway.id);
            }
            for (const socket of sockets) socket.destroy();
        }
    });
    return remoteAccess ? web : web.listen(gateway.browserPort, loopbackAddress(gateway));
}

if (!remoteAccess) for (const gateway of gateways) if (!gateway.revoked) startWebProxy(gateway);

setInterval(() => {
    sessions.prune();
    for (const [key, launch] of launches) {
        if (launch.expires <= Date.now() || !canOpenGateway(launch.gateway, launch.session)) launches.delete(key);
    }
    for (const gateway of gateways) {
        for (const [key, session] of gateway.access || []) if (!canOpenGateway(gateway, session)) gateway.access.delete(key);
        const proxy = webProxies.get(gateway.id);
        if (remoteAccess && proxy && !gateway.access?.size && !proxy.sockets.size) proxy.shutdown();
    }
}, 30000).unref();

if (addressPort) {
    http.createServer({ ...serverOptions, requestTimeout: 15000 }, (req, res) => {
        receiveAddressReport(req, res).catch(error => requestFailure(error, req, res));
    }).listen(addressPort, '127.0.0.1', () => console.log('Gateway address updates at 127.0.0.1:' + addressPort));
}

if (enrollment) {
    startEnrollmentServer(enrollment, {
        readBody, enroll: enrollGateway, automatic: input => enrollGateway(input, undefined, true),
        lease: gatewayLease, unregister: unregisterEnrollmentGateway, applyBundleTags: applyEnrollmentBundleTags
    });
}

if (apiPort) startApiServer();
else if (remoteAccess && registrationToken) console.warn('GATEWAY_REGISTRATION_TOKEN is ignored in remote mode until GATEWAY_API_PORT is set.');

audit.prune();
setInterval(() => audit.prune(), 86400000).unref();
checkTunnels();
setInterval(() => {
    try {
        checkTunnels();
    } catch (error) {
        logError('tunnel_monitor', error);
    }
}, tunnelCheckMs).unref();

server.listen(portalPort, '127.0.0.1', async () => {
    console.log('Gateway Access at ' + portalOrigin);
    if (!auth.setupToken) return;
    try {
        await writeSetupTokenFile();
        console.log('Initial admin setup token written to ' + setupTokenFile + ' (readable only by this account; deleted after setup).');
    } catch (error) {
        logError('startup', error);
        console.error('Could not write the setup token file. Check permissions on ' + store.directory + '.');
    }
});
