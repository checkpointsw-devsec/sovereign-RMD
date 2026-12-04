'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, createHash, timingSafeEqual } = require('node:crypto');
const { openDatabase } = require('./portal-database');
const { storedEnrollment, setEnrollmentToken } = require('./enrollment');
const { prepareEnrollmentBundle } = require('./enrollment-bundle');
const { GatewayRegistry } = require('./gateway-registry');

async function main() {
    const [id, origin, output, ...options] = process.argv.slice(2);
    if (!id || !origin || !output || options.length % 2 !== 0 ||
        options.some((value, index) => index % 2 === 0 && !['--ca', '--host-key'].includes(value))) {
        throw new Error('Usage: node Generate-GatewayBootstrap.js <id> <https-origin> <output> [--ca file] [--host-key path]');
    }
    const optionMap = Object.fromEntries(Array.from({ length: options.length / 2 }, (_, index) =>
        [options[index * 2], options[index * 2 + 1]]));
    const caFile = optionMap['--ca'];
    const hostKeyPath = optionMap['--host-key'];
    const store = openDatabase();
    try {
        const config = storedEnrollment(store);
        const profile = config?.profiles.get(id);
        if (!profile) throw new Error('No database enrollment profile for this gateway.');
        const registry = new GatewayRegistry(store.db);
        if (!registry.initialized() && fs.existsSync(process.env.GATEWAYS_FILE || 'gateways.json')) {
            throw new Error('Start the portal once to migrate the gateway registry before generating bundles.');
        }
        if (registry.get(id)?.revoked) {
            throw new Error('Prepare re-enrollment in the portal before generating a new bundle.');
        }
        const chunks = [];
        for await (const chunk of process.stdin) chunks.push(chunk);
        let secret = Buffer.concat(chunks).toString('utf8').trim();
        if (!secret && !profile.tokenHash) secret = randomBytes(32).toString('hex');
        if (!/^[a-f0-9]{64}$/i.test(secret)) throw new Error('Enter the current 64-character hexadecimal gateway secret.');
        const hash = createHash('sha256').update(secret).digest();
        if (profile.tokenHash && !timingSafeEqual(hash, profile.tokenHash)) {
            throw new Error('The secret does not match the stored gateway token.');
        }
        if (caFile) config.enrollmentCaFile = path.resolve(caFile);
        const destination = path.resolve(output);
        if (fs.existsSync(destination)) throw new Error('The bundle output already exists. Choose a new path.');
        fs.mkdirSync(path.dirname(destination), { recursive: true, mode: 0o700 });
        const prepared = await prepareEnrollmentBundle(config, id, secret, path.basename(destination),
            origin, path.dirname(destination), hostKeyPath || undefined);
        try {
            const result = await setEnrollmentToken(config, id, secret);
            if (result.status !== 204) throw new Error(result.error);
            prepared.save();
        } finally {
            prepared.dispose();
        }
        console.log('Gateway bootstrap saved to ' + destination + '. Transfer it over a trusted channel.');
    } finally {
        store.db.close();
    }
}

main().catch(error => {
    console.error('Bootstrap generation failed: ' + error.message);
    process.exitCode = 1;
});
