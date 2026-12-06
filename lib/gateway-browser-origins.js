'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { isIP } = require('node:net');
const { getPublicSuffix, parse } = require('tldts');

const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const suffixOptions = { allowPrivateDomains: true };
const validHostname = host => host.length <= 253 && host.split('.').every(part => label.test(part));

function cookieScopes(host) {
    const scopes = [];
    if (isIP(host.replace(/^\[(.*)\]$/, '$1'))) return scopes;
    const labels = host.split('.');
    for (let index = 0; index < labels.length; index++) {
        const scope = labels.slice(index).join('.');
        if (getPublicSuffix(scope, suffixOptions) !== scope) scopes.push(scope);
    }
    return scopes;
}

function explicitHosts(file, portalHostname) {
    let entries;
    try {
        entries = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
        throw new Error('GATEWAY_PUBLIC_HOSTS_FILE must be a readable JSON file.');
    }
    if (!entries || typeof entries !== 'object' || Array.isArray(entries)) {
        throw new Error('GATEWAY_PUBLIC_HOSTS_FILE must map gateway IDs to DNS hostnames.');
    }
    const hostsById = new Map();
    const idsByHost = new Map();
    const claimedScopes = new Set(cookieScopes(portalHostname));
    for (const [rawId, rawHost] of Object.entries(entries)) {
        const id = rawId.toLowerCase();
        const host = typeof rawHost === 'string' ? rawHost.toLowerCase() : '';
        if (!label.test(id) || hostsById.has(id) || !validHostname(host) || !parse(host, suffixOptions).domain) {
            throw new Error('GATEWAY_PUBLIC_HOSTS_FILE contains an invalid gateway ID or DNS hostname.');
        }
        const scopes = cookieScopes(host);
        if (host === portalHostname || scopes.some(scope => claimedScopes.has(scope))) {
            throw new Error('Gateway and portal hostnames must not share a domain that can scope browser cookies.');
        }
        for (const scope of scopes) claimedScopes.add(scope);
        hostsById.set(id, host);
        idsByHost.set(host, id);
    }
    return { hostsById, idsByHost };
}

function wildcardSuffix(domain, portalHostname) {
    const suffix = domain.toLowerCase();
    const parsed = parse(suffix, suffixOptions);
    // The full label is at most 41 characters. Every shared ancestor must reject Domain cookies.
    if (suffix.length > 211 || !validHostname(suffix) || !(parsed.isIcann || parsed.isPrivate) || cookieScopes(suffix).length) {
        throw new Error('GATEWAY_PUBLIC_DOMAIN and its parent domains must be on the Public Suffix List.');
    }
    if (portalHostname === suffix || portalHostname.endsWith('.' + suffix)) {
        throw new Error('PORTAL_PUBLIC_ORIGIN must use a hostname outside GATEWAY_PUBLIC_DOMAIN.');
    }
    return suffix;
}

function gatewayHostLabel(gateway) {
    // Bind the browser's cookie store to the device as well as the port, which can be reused after removal.
    const identity = createHash('sha256').update(gateway.id.toLowerCase() + '\0' + gateway.sshFingerprint).digest('hex').slice(0, 32);
    return 'gw-' + gateway.browserPort + '-' + identity;
}

function remoteBrowserOrigins(portalUrl, { domain, hostsFile } = {}) {
    if (domain && hostsFile) throw new Error('Configure one of GATEWAY_PUBLIC_DOMAIN and GATEWAY_PUBLIC_HOSTS_FILE.');
    const suffix = domain && wildcardSuffix(domain, portalUrl.hostname);
    const explicit = hostsFile && explicitHosts(hostsFile, portalUrl.hostname);
    const port = portalUrl.port ? ':' + portalUrl.port : '';
    const suffixEnd = suffix ? '.' + suffix + port : '';
    return {
        origin(gateway) {
            const host = suffix ? gatewayHostLabel(gateway) + '.' + suffix : explicit?.hostsById.get(gateway.id.toLowerCase());
            return host ? 'https://' + host + port : undefined;
        },
        match(authority) {
            if (typeof authority !== 'string') return;
            const host = authority.toLowerCase();
            if (suffix && host.endsWith(suffixEnd)) {
                const match = /^gw-([1-9]\d{0,4})-[a-f0-9]{32}$/.exec(host.slice(0, -suffixEnd.length));
                return match ? { browserPort: Number(match[1]) } : undefined;
            }
            if (explicit && (!port || host.endsWith(port))) {
                const id = explicit.idsByHost.get(port ? host.slice(0, -port.length) : host);
                return id ? { id } : undefined;
            }
        }
    };
}

module.exports = { remoteBrowserOrigins };
