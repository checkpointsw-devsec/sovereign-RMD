'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { writePrivateFile } = require('./enrollment-config-store');
const projectDirectory = path.resolve(__dirname, '..');

const marker = '# __GATEWAY_BOOTSTRAP_PAYLOAD__';
const gatewayIdPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const hostnameLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const filenamePattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,78}-enroll\.sh$/;
const secretPattern = /^[a-f0-9]{64}$/i;
const maxBundleSize = 512 * 1024;

function bundleError(status, message) {
    return Object.assign(new Error(message), { status });
}

function shellQuote(value) {
    return "'" + value.replaceAll("'", "'\\''") + "'";
}

function bundleValue(lines, key) {
    const matches = lines.filter(line => line.startsWith(key + '='));
    if (matches.length !== 1) return;
    const quoted = matches[0].slice(key.length + 1);
    const value = quoted.slice(1, -1).replaceAll("'\\''", "'");
    if (shellQuote(value) === quoted) return value;
}

function readExistingBundle(file) {
    try {
        const stat = fs.lstatSync(file, { throwIfNoEntry: false });
        if (!stat) return;
        if (!stat.isFile() || stat.nlink !== 1 || stat.size > maxBundleSize) {
            throw bundleError(409, 'Choose an unused filename or an existing enrollment bundle for this gateway.');
        }
        return fs.readFileSync(file);
    } catch (error) {
        if (error.status) throw error;
        throw bundleError(503, 'Could not read the selected bundle. Check its permissions or choose another filename.');
    }
}

function existingBundleOptions(previous, id) {
    if (!previous) return {};
    const lines = previous.toString('utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
    const bundleId = bundleValue(lines, 'bootstrap_id');
    const hasLauncher = lines.includes('exec sh "$enrollment" enroll "$@" "$profile"');
    const origin = bundleValue(lines, 'bootstrap_url');
    const ca = bundleValue(lines, 'bootstrap_ca');
    const hostKeyPath = bundleValue(lines, 'bootstrap_ssh_host_key_file');
    const secret = bundleValue(lines, 'bootstrap_token');
    if (lines[0] !== '#!/bin/sh' || !hasLauncher || bundleId !== id ||
        !origin || ca === undefined || !secretPattern.test(secret || '') ||
        !bundleValue(lines, 'bootstrap_enrollment') || !bundleValue(lines, 'bootstrap_connector') ||
        (hostKeyPath && !/^\/[^\r\n]+$/.test(hostKeyPath))) {
        throw bundleError(409, 'The selected filename already belongs to a different file or gateway.');
    }
    return { origin, ca, hostKeyPath };
}

function enrollmentOrigin(config, supplied, previous) {
    let candidate = String(supplied ?? '').trim() || previous;
    const host = config.listenHost;
    if (!candidate && host && !/^(?:0\.0\.0\.0|127\.|::(?:1)?$)/.test(host)) {
        candidate = 'https://' + (host.includes(':') ? '[' + host + ']' : host) + ':' + config.port;
    }
    const url = typeof candidate === 'string' && /^https:\/\/(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(?::[0-9]{1,5})?\/?$/i.test(candidate)
        ? URL.parse(candidate) : null;
    if (!url || url.port === '0' || (!url.hostname.startsWith('[') &&
        (url.hostname.length > 253 || !url.hostname.split('.').every(part => hostnameLabel.test(part))))) {
        throw bundleError(400, 'Enter the gateway enrollment HTTPS origin, for example https://192.0.2.10:18444.');
    }
    return url.origin;
}

function enrollmentCa(config, previousCa) {
    let ca;
    try {
        ca = config.enrollmentCaFile ? fs.readFileSync(config.enrollmentCaFile, 'utf8') :
            previousCa ? Buffer.from(previousCa, 'base64').toString('utf8') : '';
    } catch (error) {
        throw bundleError(503, 'Could not read the configured enrollment CA file.');
    }
    ca = ca.replace(/^\uFEFF/, '');
    if (ca) {
        const certificate = /-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
        if (!ca.includes('-----BEGIN CERTIFICATE-----') || ca.replace(certificate, '').trim()) {
            throw bundleError(400, 'The enrollment CA must contain only public PEM certificates.');
        }
        return Buffer.from(ca.replace(/\r\n/g, '\n')).toString('base64');
    }
    return '';
}

function readSource(filename) {
    return fs.readFileSync(path.join(projectDirectory, filename), 'utf8').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
}

async function prepareEnrollmentBundle(config, id, secret, filename, origin, outputDirectory = projectDirectory, hostKeyPath, automatic) {
    if (typeof id !== 'string' || !gatewayIdPattern.test(id) ||
        typeof secret !== 'string' || !secretPattern.test(secret)) {
        throw bundleError(400, 'Use a gateway ID and a 64-character hexadecimal secret.');
    }
    const name = String(filename ?? '').trim() || id + '-enroll.sh';
    if (!filenamePattern.test(name)) {
        throw bundleError(400, 'Choose a simple filename ending in -enroll.sh, without directories.');
    }
    const destination = path.join(outputDirectory, name);
    const previous = readExistingBundle(destination);
    const options = existingBundleOptions(previous, id);
    if (hostKeyPath !== undefined) {
        if (hostKeyPath && !/^\/[^\r\n]+$/.test(hostKeyPath)) {
            throw bundleError(400, 'Use an absolute Linux SSH host public key path.');
        }
        options.hostKeyPath = hostKeyPath;
    }
    const url = enrollmentOrigin(config, origin, options.origin);
    const ca = enrollmentCa(config, options.ca);

    let data;
    try {
        const template = readSource('gateway-bootstrap.sh.in');
        if (template.split(marker).length !== 2) throw new Error('Invalid template');
        const fields = {
            bootstrap_id: id,
            bootstrap_url: url,
            bootstrap_token: secret,
            bootstrap_ca: ca,
            bootstrap_ssh_host_key_file: options.hostKeyPath || '',
            bootstrap_enrollment: Buffer.from(readSource('gateway-enrollment.sh')).toString('base64'),
            bootstrap_connector: Buffer.from(readSource('connector.sh')).toString('base64')
        };
        if (automatic) {
            fields.bootstrap_identity_mode = automatic.identity_mode;
            fields.bootstrap_interface = automatic.interface_name;
        }
        const payload = Object.entries(fields).map(([key, value]) => key + '=' + shellQuote(value)).join('\n');
        data = Buffer.from(template.replace(marker, () => payload));
    } catch {
        throw bundleError(503, 'Could not build the enrollment bundle from the portal scripts.');
    }
    if (data.length > maxBundleSize) throw bundleError(400, 'The enrollment bundle is too large.');

    const temporary = path.join(outputDirectory, '.enrollment-bundle-' + randomUUID() + '-enroll.sh');
    function dispose() {
        try {
            fs.rmSync(temporary, { force: true });
        } catch {
            // A leftover staged file retains its private access controls.
        }
    }
    try {
        await writePrivateFile(temporary, data);
    } catch {
        dispose();
        throw bundleError(503, 'Could not stage a private enrollment bundle in the project folder.');
    }

    return {
        filename: name,
        save() {
            try {
                const current = readExistingBundle(destination);
                if (previous ? !current?.equals(previous) : current) {
                    throw bundleError(409, 'The selected filename changed while the bundle was being prepared.');
                }
                if (previous) fs.renameSync(temporary, destination);
                else fs.linkSync(temporary, destination);
                dispose();
            } catch (error) {
                if (error.status) throw error;
                throw bundleError(503, 'Could not write the bundle. Check the file is writable or choose another filename.');
            }
        },
        dispose
    };
}

module.exports = { prepareEnrollmentBundle };
