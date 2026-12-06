'use strict';

// Used by install-portal.py through "docker compose exec -T portal node Configure-Enrollment.js <command>".
//   status      prints {"configured", "enrollmentPort", "portStart", "portEnd"}
//   relay-key   prints the portal's relay sign-in public key (created when missing)
//   repair-relay-key  replaces a malformed portal key and prints the public key for the relay
//   apply       reads JSON settings on stdin and stores them, unless enrollment is already configured
//               and "force" is not set. The listener starts after a portal restart. Run it with the portal
//               stopped (docker compose run), because it may update gateway records the portal keeps in memory.
//   test-relay  signs in to the configured relay with the pinned host key and runs "true"
const { Client } = require('ssh2');
const { openDatabase } = require('./portal-database');
const { saveSettings } = require('./enrollment-database');
const { storedEnrollment } = require('./enrollment');
const { automaticSettings, identityModes } = require('./automatic-enrollment');
const { ensureRelayKey } = require('./relay-management-key');

function readStdin() {
    return new Promise((resolve, reject) => {
        let data = '';
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', chunk => { data += chunk; });
        process.stdin.on('end', () => resolve(data));
        process.stdin.on('error', reject);
    });
}

const configured = store => Boolean(store.db.prepare('SELECT 1 FROM enrollment_settings WHERE id = 1').get());

async function apply(store, input) {
    if (configured(store) && input.force !== true) {
        return { applied: false, message: 'Enrollment settings already exist; they were kept.' };
    }
    const previousTarget = store.db.prepare('SELECT relay_target FROM enrollment_settings WHERE id = 1').get()?.relay_target;
    await ensureRelayKey(store);
    const current = automaticSettings(store.db);
    const requested = input.automatic || {};
    const identityMode = requested.identityMode ?? current.identity_mode;
    if (!identityModes.includes(identityMode)) throw new Error('Unknown identity mode ' + identityMode + '.');
    await saveSettings(store, {
        listenHost: input.listenHost, port: input.port,
        tlsCertFile: input.tlsCertFile, tlsKeyFile: input.tlsKeyFile, enrollmentCaFile: input.enrollmentCaFile,
        automatic: {
            enabled: requested.enabled ?? Boolean(current.enabled), identityMode,
            allowReenrollment: Boolean(current.allow_reenrollment),
            interfaceName: requested.interfaceName ?? current.interface_name,
            portStart: requested.portStart ?? current.port_start, portEnd: requested.portEnd ?? current.port_end,
            webHost: current.web_host, webPort: current.web_port
        },
        relay: { platform: input.relay.platform, target: input.relay.target, auth: 'key',
            hostPublicKeyFile: input.relay.hostPublicKeyFile }
    });
    const moved = previousTarget && previousTarget !== input.relay.target ? rebindGateways(store, previousTarget) : 0;
    return { applied: true, message: 'Enrollment settings saved.' +
        (moved ? ' ' + moved + ' gateway(s) moved to relay address ' + input.relay.target + '; rerun their enrollment.' : '') };
}

// A new address for the same relay (same pinned host key and platform) keeps existing gateways valid. Their
// stored binding follows the new address, so a rerun of the gateway enrollment receives the corrected invitation.
// Run only while the portal is stopped: it keeps gateway records in memory and would write the old binding back.
function rebindGateways(store, previousTarget) {
    const relay = storedEnrollment(store).relay;
    const update = store.db.prepare('UPDATE gateways SET relay_binding = ? WHERE id = ?');
    let moved = 0;
    store.db.exec('BEGIN IMMEDIATE');
    try {
        for (const row of store.db.prepare('SELECT id, relay_binding FROM gateways WHERE relay_binding IS NOT NULL').all()) {
            const binding = JSON.parse(row.relay_binding);
            if (binding.target !== previousTarget || binding.hostPublicKey !== relay.hostPublicKey ||
                binding.platform !== relay.platform) continue;
            update.run(JSON.stringify({ ...binding, target: relay.target }), row.id);
            moved++;
        }
        store.db.exec('COMMIT');
    } catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
    return moved;
}

function testRelay(store) {
    const config = storedEnrollment(store);
    if (!config) throw new Error('Enrollment is not configured.');
    const relay = config.relay;
    return new Promise((resolve, reject) => {
        const client = new Client();
        let verifiedHost = false;
        const done = error => { client.destroy(); error ? reject(error) : resolve(); };
        client.on('error', () => done(new Error(verifiedHost ? 'The relay rejected the portal key for ' + relay.target + '.' :
            'Could not reach ' + relay.target + ' with the pinned host key.')));
        client.once('ready', () => client.exec('true', (error, stream) => {
            if (error) return done(new Error('The relay refused to run a command.'));
            stream.resume();
            stream.stderr.resume();
            stream.once('close', code => done(code === 0 ? undefined : new Error('The relay test command failed.')));
        }));
        client.connect({
            host: relay.host, port: 22, username: relay.username, privateKey: relay.privateKey, readyTimeout: 8000,
            algorithms: { serverHostKey: relay.hostAlgorithms },
            hostVerifier: key => (verifiedHost = key.equals(relay.pinnedKey))
        });
    });
}

async function main() {
    const command = process.argv[2];
    const store = openDatabase();
    try {
        if (command === 'status') {
            const settings = store.db.prepare('SELECT port FROM enrollment_settings WHERE id = 1').get();
            const automatic = automaticSettings(store.db);
            console.log(JSON.stringify({ configured: Boolean(settings), enrollmentPort: settings?.port,
                portStart: automatic.port_start, portEnd: automatic.port_end }));
        } else if (command === 'relay-key' || command === 'repair-relay-key') {
            console.log((await ensureRelayKey(store, { replaceInvalid: command === 'repair-relay-key' })).public_key);
        } else if (command === 'apply') {
            console.log(JSON.stringify(await apply(store, JSON.parse(await readStdin()))));
        } else if (command === 'test-relay') {
            await testRelay(store);
            console.log('Relay sign-in works.');
        } else {
            throw new Error('Usage: node Configure-Enrollment.js status|relay-key|repair-relay-key|apply|test-relay');
        }
    } finally {
        store.db.close();
    }
}

main().catch(error => {
    console.error('Enrollment configuration failed: ' + error.message);
    process.exitCode = 1;
});
