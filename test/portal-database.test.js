'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { openDatabase } = require('../lib/portal-database');
const { PortalAuth } = require('../lib/portal-auth');
const { PortalGroups } = require('../lib/portal-groups');
const totp = require('../lib/totp');
const { saveSettings, importEnrollment, saveProfile } = require('../lib/enrollment-database');
const { storedEnrollment } = require('../lib/enrollment');
const { GatewayRegistry } = require('../lib/gateway-registry');

const root = path.resolve(__dirname, '..');
const cert = require.resolve('ssh2/test/fixtures/https_cert.pem');
const key = require.resolve('ssh2/test/fixtures/https_key.pem');

test('data defaults to the project folder independently of working directory and supports an override', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-location-test-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const env = { ...process.env, LOCALAPPDATA: directory, XDG_STATE_HOME: directory };
    delete env.GATEWAY_DATA_DIR;
    const script = 'process.stdout.write(require(' +
        JSON.stringify(path.join(root, 'lib', 'portal-database.js')) + ').dataDirectory())';
    const defaults = spawnSync(process.execPath, ['-e', script], { cwd: directory, env, encoding: 'utf8' });
    assert.equal(defaults.status, 0, defaults.stderr);
    assert.equal(defaults.stdout, path.join(root, 'data'));
    const override = spawnSync(process.execPath, ['-e', script], {
        cwd: directory, env: { ...env, GATEWAY_DATA_DIR: 'custom-data' }, encoding: 'utf8'
    });
    assert.equal(override.status, 0, override.stderr);
    assert.equal(override.stdout, path.join(directory, 'custom-data'));
    assert.deepEqual(fs.readdirSync(directory), []);
});

test('credentials persist, setup is one-time, and revoked authorization cannot commit', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-auth-test-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    let store = openDatabase(directory);
    let auth = new PortalAuth(store.db, directory);
    assert.equal((await auth.setup('wrong', 'password-at-least-12', 'password-at-least-12')).status, 401);
    assert.equal((await auth.setup(auth.setupToken, 'password-at-least-12', 'password-at-least-12')).status, 201);
    assert.equal((await auth.createUser('operator', 'another-password', 'operator', () => false)).status, 403);
    assert.equal((await auth.createUser('sam', 'operator-password', 'viewer')).status, 400);
    assert.equal((await auth.createUser('sam', 'operator-password', 'operator', undefined,
        [' Branch A ', 'Production', 'Branch A'])).status, 201);
    store.db.close();
    store = openDatabase(directory);
    auth = new PortalAuth(store.db, directory);
    assert.equal(auth.setupToken, null);
    assert.equal((await auth.authenticate('admin', 'password-at-least-12')).status, 200);
    assert.equal((await auth.setup('anything', 'password-at-least-12', 'password-at-least-12')).status, 409);
    assert.equal(auth.getUser('operator'), undefined);
    const operator = await auth.authenticate('sam', 'operator-password');
    assert.deepEqual(operator.user, { username: 'sam', role: 'operator', accessTags: ['Branch A', 'Production'] });
    const groups = new PortalGroups(store.db);
    groups.create({ name: 'admins', role: 'admin' });
    groups.changeMembers('admins', ['sam'], true);
    const groupAdmin = await auth.authenticate('sam', 'operator-password');
    assert.deepEqual(groupAdmin.user, { username: 'sam', role: 'admin', accessTags: ['Branch A', 'Production'] });
    const secret = totp.newSecret();
    const step = totp.currentStep();
    assert.equal((await auth.enableMfa('sam', secret, totp.code(secret, step - 1))).status, 204);
    const verified = await auth.verifyMfa('sam', totp.code(secret, step));
    assert.deepEqual(verified.user, groupAdmin.user);
    assert.equal(auth.updateUser('admin', 'sam', { role: 'operator', accessTags: ['north'] }).status, 409);
    assert.equal(auth.getUser('admin').role, 'admin');
    assert.deepEqual(auth.getUser('admin').accessTags, []);

    assert.throws(() => auth.updateUser('sam', 'admin', { enabled: false, accessTags: 'Branch A' }), { status: 400 });
    assert.equal(auth.getUser('sam').enabled, 1);
    assert.equal(auth.updateUser('sam', 'admin', { enabled: false, accessTags: [] }).status, 204);
    assert.equal(auth.getUser('sam').enabled, 0);
    assert.deepEqual(auth.getUser('sam').accessTags, []);
    store.db.close();
});

test('enrollment import validates TLS, encrypts relay credential, and generator persists its token', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-enrollment-test-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const hostKey = path.join(directory, 'relay.pub');
    fs.copyFileSync(require.resolve('ssh2/test/fixtures/keyParser/openssh_new_ed25519.pub'), hostKey);
    const file = path.join(directory, 'old.json');
    const registry = path.join(directory, 'gateways.json');
    fs.writeFileSync(registry, '[]');
    const config = {
        listenHost: '127.0.0.1', port: 18444, tlsCertFile: cert, tlsKeyFile: cert,
        relay: { platform: 'Linux', target: 'tunnel@localhost', password: 'relay-secret-value', hostPublicKeyFile: hostKey },
        gateways: { lab: { name: 'Lab', accessTags: ['Branch A', 'Production'] } }
    };
    fs.writeFileSync(file, JSON.stringify(config));
    const store = openDatabase(directory);
    new GatewayRegistry(store.db).initialize(registry, () => {});
    await assert.rejects(importEnrollment(store, file));
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_settings').get().count, 0);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count, 0);
    config.tlsKeyFile = key;
    config.gateways.LAB = { name: 'Conflicting lab' };
    fs.writeFileSync(file, JSON.stringify(config));
    await assert.rejects(importEnrollment(store, file), /unique regardless of case/);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_settings').get().count, 0);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM enrollment_profiles').get().count, 0);
    delete config.gateways.LAB;
    fs.writeFileSync(file, JSON.stringify(config));
    assert.equal(await importEnrollment(store, file), 1);
    await assert.rejects(importEnrollment(store, file), /already exist/);
    const encrypted = Buffer.from(store.db.prepare('SELECT relay_password FROM enrollment_settings').get().relay_password);
    assert.equal(encrypted.includes(Buffer.from('relay-secret-value')), false);
    assert.equal(storedEnrollment(store).relay.password, 'relay-secret-value');
    const invalid = { ...config, relay: { ...config.relay }, tlsKeyFile: cert };
    await assert.rejects(saveSettings(store, invalid));
    assert.equal(storedEnrollment(store).relay.password, 'relay-secret-value');
    saveProfile(store.db, 'lab', { name: 'Lab' });
    assert.deepEqual(storedEnrollment(store).profiles.get('lab').settings.accessTags, ['Branch A', 'Production']);
    saveProfile(store.db, 'lab', { name: 'Lab', accessTags: [] });
    assert.deepEqual(storedEnrollment(store).profiles.get('lab').settings.accessTags, []);
    store.db.close();
    const bundle = path.join(directory, 'lab-enroll.sh');
    const generated = spawnSync(process.execPath, [path.join(root, 'Generate-GatewayBootstrap.js'),
        'lab', 'https://localhost:18444', bundle], {
        cwd: root, env: { ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: registry },
        input: '', encoding: 'utf8'
    });
    assert.equal(generated.status, 0, generated.stderr);
    const contents = fs.readFileSync(bundle, 'utf8');
    const secret = /bootstrap_token='([a-f0-9]{64})'/.exec(contents)?.[1];
    assert.ok(secret);
    const missingCa = spawnSync(process.execPath, [path.join(root, 'Generate-GatewayBootstrap.js'),
        'lab', 'https://localhost:18444', path.join(directory, 'missing-ca-enroll.sh'), '--ca', path.join(directory, 'missing.pem')], {
        cwd: root, env: { ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: registry },
        input: secret, encoding: 'utf8'
    });
    assert.notEqual(missingCa.status, 0);
    assert.match(missingCa.stderr, /Could not read the configured enrollment CA/);
    const reopened = openDatabase(directory);
    assert.match(reopened.db.prepare("SELECT token_hash FROM enrollment_profiles WHERE id = 'lab'").get().token_hash, /^[a-f0-9]{64}$/);
    new GatewayRegistry(reopened.db).add({
        id: 'lab', name: 'Lab', webHost: 'localhost', webPort: 443, browserPort: 11000,
        webTunnelPort: 11001, sshTunnelPort: 11002, sshFingerprint: 'SHA256:' + 'A'.repeat(43), revoked: true
    });
    reopened.db.close();
    const revoked = spawnSync(process.execPath, [path.join(root, 'Generate-GatewayBootstrap.js'),
        'lab', 'https://localhost:18444', path.join(directory, 'revoked-enroll.sh')], {
        cwd: root, env: { ...process.env, GATEWAY_DATA_DIR: directory, GATEWAYS_FILE: registry },
        input: secret, encoding: 'utf8'
    });
    assert.notEqual(revoked.status, 0);
    assert.match(revoked.stderr, /Prepare re-enrollment/);
});
