'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { openDatabase } = require('../lib/portal-database');
const { PortalAuth } = require('../lib/portal-auth');
const { PortalGroups } = require('../lib/portal-groups');

function groupDatabase(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-groups-test-'));
    let store = openDatabase(directory);
    t.after(() => {
        if (store.db.isOpen) store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    return {
        get db() { return store.db; },
        reopen() {
            store.db.close();
            store = openDatabase(directory);
        }
    };
}

function addOperator(db, name, accessTags = []) {
    db.prepare(`INSERT INTO users (username, salt, password_hash, role, access_tags)
        VALUES (?, X'00', X'00', 'operator', ?)`).run(name, JSON.stringify(accessTags));
}

test('role migration preserves users, group membership and access to existing gateways', t => {
    const store = groupDatabase(t);
    store.db.exec(`
        DROP TABLE group_memberships;
        DROP TABLE users;
        ALTER TABLE portal_groups DROP COLUMN role;
        CREATE TABLE users (
            username TEXT PRIMARY KEY, salt BLOB NOT NULL, password_hash BLOB NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'viewer')),
            enabled INTEGER NOT NULL, totp_secret BLOB, totp_last_step INTEGER, access_tags TEXT NOT NULL
        );
        CREATE TABLE group_memberships (
            group_name TEXT NOT NULL REFERENCES portal_groups(name) ON UPDATE CASCADE ON DELETE CASCADE,
            username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
            PRIMARY KEY (group_name, username)
        );
        INSERT INTO users VALUES
            ('admin', X'00', X'00', 'admin', 1, NULL, NULL, '[]'),
            ('alice', X'00', X'00', 'viewer', 1, X'1234', 42, '["existing"]'),
            ('bob', X'00', X'00', 'operator', 0, NULL, NULL, '[]');
        INSERT INTO portal_groups VALUES ('branch-team', '["branch"]'), ('legacy-operator-access', '[]');
        INSERT INTO group_memberships VALUES ('branch-team', 'alice');
        INSERT INTO gateways (id, name, web_host, web_port, browser_port, web_tunnel_port, ssh_tunnel_port,
            ssh_fingerprint, public_ipv4_reported, public_ipv6_reported, search_terms, access_tags)
            VALUES ('lab', 'Lab', 'localhost', 443, 10000, 10001, 10002, 'fingerprint', 0, 0, 'lab', '["existing"]');
        UPDATE automatic_enrollment SET access_tags = '["legacy-operator-access-2"]';
        PRAGMA user_version = 6;
    `);
    store.reopen();

    assert.equal(store.db.prepare('PRAGMA user_version').get().user_version, 8);
    assert.deepEqual(store.db.prepare('PRAGMA foreign_key_check').all(), []);
    const groups = new PortalGroups(store.db);
    assert.deepEqual(groups.groupsForUser('alice'), ['branch-team']);
    assert.deepEqual(groups.groupsForUser('admin'), []);
    const user = store.db.prepare("SELECT role, hex(totp_secret) AS secret, totp_last_step, access_tags FROM users WHERE username = 'alice'").get();
    assert.deepEqual({ ...user }, { role: 'operator', secret: '1234', totp_last_step: 42, access_tags: '["existing"]' });
    assert.deepEqual(groups.effectiveTags('alice', JSON.parse(user.access_tags)), ['existing', 'branch']);
    const tag = 'legacy-operator-access-3';
    assert.deepEqual(groups.get(tag), { name: tag, role: 'operator', accessTags: [tag] });
    assert.deepEqual(groups.members(tag), ['bob']);
    assert.deepEqual(JSON.parse(store.db.prepare("SELECT access_tags FROM gateways WHERE id = 'lab'").get().access_tags), ['existing', tag]);
    assert.equal(store.db.prepare("SELECT enabled FROM users WHERE username = 'bob'").get().enabled, 0);
    assert.throws(() => store.db.prepare("UPDATE users SET role = 'viewer' WHERE username = 'alice'").run(), /CHECK constraint/);
    assert.deepEqual(JSON.parse(store.db.prepare('SELECT access_tags FROM automatic_enrollment').get().access_tags), ['legacy-operator-access-2']);
    groups.changeMembers(tag, ['bob'], false);
    store.reopen();
    assert.deepEqual(new PortalGroups(store.db).groupsForUser('bob'), []);
});

test('group updates retain independent grants and membership changes are atomic', t => {
    const { db } = groupDatabase(t);
    const groups = new PortalGroups(db);
    addOperator(db, 'alice');
    addOperator(db, 'bob');
    const auth = new PortalAuth(db);

    assert.deepEqual(groups.create({ name: ' North ', accessTags: ['common', 'North', 'North'] }),
        { name: 'north', role: 'operator', accessTags: ['common', 'North'] });
    groups.create({ name: 'south', accessTags: ['common', 'south'] });
    assert.throws(() => groups.create({ name: 'NORTH' }), { status: 409 });
    assert.throws(() => groups.create({ name: 'has spaces' }), { status: 400 });
    assert.throws(() => groups.create({ name: 'invalid-role', role: 'viewer' }), { status: 400 });
    assert.deepEqual(groups.list(1, 1).map(group => group.name), ['south']);

    assert.throws(() => groups.changeMembers('north', ['bob', 'missing'], true), { status: 404 });
    assert.deepEqual(groups.members('north'), []);
    groups.changeMembers('north', ['Alice', 'alice', 'bob'], true);
    groups.changeMembers('south', ['alice'], true);
    assert.deepEqual(groups.members('north'), ['alice', 'bob']);
    assert.deepEqual(groups.members('north', 1, 1), ['bob']);
    assert.deepEqual(groups.groupsForUser('Alice'), ['north', 'south']);
    assert.deepEqual(groups.effectiveTags('alice', ['direct', 'North']), ['direct', 'North', 'common', 'south']);
    assert.equal(auth.getAccess('alice').role, 'operator');
    assert.throws(() => groups.update('north', { role: 'viewer' }), { status: 400 });
    assert.equal(groups.update('north', { role: 'admin' }).role, 'admin');
    assert.equal(auth.getUser('alice').role, 'operator');
    assert.equal(auth.getAccess('alice').role, 'admin');

    assert.deepEqual(groups.changeTags('north', ['new', 'common'], true).accessTags, ['common', 'North', 'new']);
    assert.deepEqual(groups.changeTags('north', ['common', 'north', 'absent'], false).accessTags, ['North', 'new']);
    assert.deepEqual(groups.effectiveTags('alice', ['common']), ['common', 'North', 'new', 'south']);

    assert.throws(() => groups.update('north', { name: 'south', accessTags: [] }), { status: 409 });
    assert.deepEqual(groups.get('north').accessTags, ['North', 'new']);
    assert.deepEqual(groups.update('north', { name: 'primary-team' }), { name: 'primary-team', role: 'admin', accessTags: ['North', 'new'] });
    assert.deepEqual(groups.members('primary-team'), ['alice', 'bob']);
    assert.deepEqual(groups.groupsForUser('alice'), ['primary-team', 'south']);
    groups.changeMembers('south', ['alice', 'missing'], false);
    assert.deepEqual(groups.effectiveTags('alice'), ['North', 'new']);

    db.prepare('DELETE FROM users WHERE username = ?').run('bob');
    addOperator(db, 'bob');
    assert.deepEqual(groups.groupsForUser('bob'), []);
    groups.delete('primary-team');
    assert.equal(auth.getAccess('alice').role, 'operator');
    assert.deepEqual(groups.effectiveTags('alice', ['direct']), ['direct']);
    assert.throws(() => groups.members('primary-team'), { status: 404 });
});
