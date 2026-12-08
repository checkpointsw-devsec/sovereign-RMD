'use strict';

const { changeAccessTags, normalizeAccessTags, readAccessTags } = require('./access-tags');
const { HttpError } = require('./http-safety');
const { normalizeUsername, writeTransaction } = require('./portal-database');
const { userRoles } = require('./portal-auth');

function groupName(value) {
    const name = normalizeUsername(value);
    if (!name) throw new HttpError(400, 'Group names must be 3–64 letters, digits, dots, underscores or dashes, starting with a letter or digit.');
    return name;
}

function readGroup(row) {
    if (row) return { name: row.name, role: row.role, accessTags: readAccessTags(row.access_tags) };
}

function groupRole(role) {
    if (!userRoles.includes(role)) throw new HttpError(400, 'Group role must be admin or operator.');
    return role;
}

class PortalGroups {
    constructor(db) {
        this.db = db;
        this.lookup = db.prepare('SELECT name, role, access_tags FROM portal_groups WHERE name = ?');
        this.userGroups = db.prepare('SELECT group_name FROM group_memberships WHERE username = ? ORDER BY group_name');
        this.userGroupTags = db.prepare(`SELECT DISTINCT tag.value AS tag FROM group_memberships AS membership
            JOIN portal_groups AS groups ON groups.name = membership.group_name
            JOIN json_each(groups.access_tags) AS tag
            WHERE membership.username = ? ORDER BY tag.value`);
    }

    list(limit = -1, offset = 0) {
        return this.db.prepare('SELECT name, role, access_tags FROM portal_groups ORDER BY name LIMIT ? OFFSET ?')
            .all(limit, offset).map(readGroup);
    }

    get(name) {
        return readGroup(this.lookup.get(normalizeUsername(name)));
    }

    require(name) {
        const group = this.get(name);
        if (!group) throw new HttpError(404, 'Group not found.');
        return group;
    }

    create({ name, role = 'operator', accessTags }) {
        name = groupName(name);
        const row = this.db.prepare(`INSERT INTO portal_groups (name, role, access_tags) VALUES (?, ?, ?)
            ON CONFLICT(name) DO NOTHING RETURNING name, role, access_tags`)
            .get(name, groupRole(role), JSON.stringify(normalizeAccessTags(accessTags)));
        if (!row) throw new HttpError(409, 'That group already exists.');
        return readGroup(row);
    }

    update(name, changes) {
        const newName = changes.name === undefined ? undefined : groupName(changes.name);
        const newRole = changes.role === undefined ? undefined : groupRole(changes.role);
        const tags = changes.accessTags === undefined ? undefined : normalizeAccessTags(changes.accessTags);
        return writeTransaction(this.db, () => {
            const group = this.require(name);
            const target = newName ?? group.name;
            if (target !== group.name && this.get(target)) throw new HttpError(409, 'That group already exists.');
            const accessTags = tags ?? group.accessTags;
            const role = newRole ?? group.role;
            this.db.prepare('UPDATE portal_groups SET name = ?, role = ?, access_tags = ? WHERE name = ?')
                .run(target, role, JSON.stringify(accessTags), group.name);
            return { name: target, role, accessTags };
        });
    }

    delete(name) {
        const deleted = this.db.prepare('DELETE FROM portal_groups WHERE name = ?').run(normalizeUsername(name));
        if (!deleted.changes) throw new HttpError(404, 'Group not found.');
    }

    changeTags(name, tags, add) {
        return writeTransaction(this.db, () => {
            const group = this.require(name);
            const accessTags = changeAccessTags(group.accessTags, tags, add);
            this.db.prepare('UPDATE portal_groups SET access_tags = ? WHERE name = ?').run(JSON.stringify(accessTags), group.name);
            return { ...group, accessTags };
        });
    }

    members(name, limit = -1, offset = 0) {
        const group = this.require(name);
        return this.db.prepare('SELECT username FROM group_memberships WHERE group_name = ? ORDER BY username LIMIT ? OFFSET ?')
            .all(group.name, limit, offset).map(row => row.username);
    }

    changeMembers(name, members, add) {
        if (!Array.isArray(members)) throw new HttpError(400, 'Members must be an array of usernames.');
        const usernames = members.map(normalizeUsername);
        if (usernames.includes('')) throw new HttpError(400, 'Members must be an array of valid usernames.');
        const json = JSON.stringify(usernames);
        writeTransaction(this.db, () => {
            const group = this.require(name);
            if (!add) {
                this.db.prepare(`DELETE FROM group_memberships
                    WHERE group_name = ? AND username IN (SELECT value FROM json_each(?))`).run(group.name, json);
                return;
            }
            const unknown = this.db.prepare(`SELECT member.value AS username FROM json_each(?) AS member
                WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = member.value) LIMIT 1`).get(json);
            if (unknown) throw new HttpError(404, 'User not found: ' + unknown.username + '.');
            this.db.prepare(`INSERT INTO group_memberships (group_name, username)
                SELECT ?, value FROM json_each(?) WHERE true ON CONFLICT(group_name, username) DO NOTHING`).run(group.name, json);
        });
    }

    groupsForUser(username) {
        return this.userGroups.all(normalizeUsername(username)).map(row => row.group_name);
    }

    effectiveTags(username, directTags = []) {
        const inheritedTags = this.userGroupTags.all(normalizeUsername(username)).map(row => row.tag);
        return [...new Set([...directTags, ...inheritedTags])];
    }
}

module.exports = { PortalGroups };
