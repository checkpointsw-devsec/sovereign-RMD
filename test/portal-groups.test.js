'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { openDatabase } = require('../lib/portal-database');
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

function addViewer(db, name, accessTags = []) {
    db.prepare(`INSERT INTO users (username, salt, password_hash, role, access_tags)
        VALUES (?, X'00', X'00', 'viewer', ?)`).run(name, JSON.stringify(accessTags));
}

test('migration adds groups to a tagged portal database and preserves existing users and grants', t => {
    const store = groupDatabase(t);
    store.db.exec('DROP TABLE group_memberships; DROP TABLE portal_groups; PRAGMA user_version = 5;');
    addViewer(store.db, 'alice', ['existing']);
    store.reopen();

    assert.equal(store.db.prepare('PRAGMA user_version').get().user_version, 6);
    const groups = new PortalGroups(store.db);
    assert.deepEqual(groups.list(), []);
    assert.deepEqual(groups.groupsForUser('alice'), []);
    const user = store.db.prepare('SELECT access_tags FROM users WHERE username = ?').get('alice');
    assert.deepEqual(groups.effectiveTags('alice', JSON.parse(user.access_tags)), ['existing']);

    groups.create({ name: 'branch-team', accessTags: ['branch'] });
    groups.changeMembers('branch-team', ['alice'], true);
    store.reopen();
    assert.deepEqual(new PortalGroups(store.db).effectiveTags('alice', ['existing']), ['existing', 'branch']);
});

test('group updates retain independent grants and membership changes are atomic', t => {
    const { db } = groupDatabase(t);
    const groups = new PortalGroups(db);
    addViewer(db, 'alice');
    addViewer(db, 'bob');

    assert.deepEqual(groups.create({ name: ' North ', accessTags: ['common', 'North', 'North'] }),
        { name: 'north', accessTags: ['common', 'North'] });
    groups.create({ name: 'south', accessTags: ['common', 'south'] });
    assert.throws(() => groups.create({ name: 'NORTH' }), { status: 409 });
    assert.throws(() => groups.create({ name: 'has spaces' }), { status: 400 });
    assert.deepEqual(groups.list(1, 1).map(group => group.name), ['south']);

    assert.throws(() => groups.changeMembers('north', ['bob', 'missing'], true), { status: 404 });
    assert.deepEqual(groups.members('north'), []);
    groups.changeMembers('north', ['Alice', 'alice', 'bob'], true);
    groups.changeMembers('south', ['alice'], true);
    assert.deepEqual(groups.members('north'), ['alice', 'bob']);
    assert.deepEqual(groups.members('north', 1, 1), ['bob']);
    assert.deepEqual(groups.groupsForUser('Alice'), ['north', 'south']);
    assert.deepEqual(groups.effectiveTags('alice', ['direct', 'North']), ['direct', 'North', 'common', 'south']);

    assert.deepEqual(groups.changeTags('north', ['new', 'common'], true).accessTags, ['common', 'North', 'new']);
    assert.deepEqual(groups.changeTags('north', ['common', 'north', 'absent'], false).accessTags, ['North', 'new']);
    assert.deepEqual(groups.effectiveTags('alice', ['common']), ['common', 'North', 'new', 'south']);

    assert.throws(() => groups.update('north', { name: 'south', accessTags: [] }), { status: 409 });
    assert.deepEqual(groups.get('north').accessTags, ['North', 'new']);
    assert.deepEqual(groups.update('north', { name: 'primary-team' }), { name: 'primary-team', accessTags: ['North', 'new'] });
    assert.deepEqual(groups.members('primary-team'), ['alice', 'bob']);
    assert.deepEqual(groups.groupsForUser('alice'), ['primary-team', 'south']);
    groups.changeMembers('south', ['alice', 'missing'], false);
    assert.deepEqual(groups.effectiveTags('alice'), ['North', 'new']);

    db.prepare('DELETE FROM users WHERE username = ?').run('bob');
    addViewer(db, 'bob');
    assert.deepEqual(groups.groupsForUser('bob'), []);
    groups.delete('primary-team');
    assert.deepEqual(groups.effectiveTags('alice', ['direct']), ['direct']);
    assert.throws(() => groups.members('primary-team'), { status: 404 });
});
