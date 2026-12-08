'use strict';

const { escape, pageHead, notice, badge, roleNames, accessTagsField, accessTagsText } = require('./common');

function setupPage(filename, message) {
    return '<section class="auth-card"><h1>Gateway Access</h1><p class="lead">First-time setup</p>' +
        '<noscript><p>JavaScript is required for initial setup.</p></noscript></section>' +
        '<dialog id="initial-setup" aria-labelledby="setup-title">' +
        '<h2 id="setup-title">Create the administrator password</h2>' +
        '<p>Enter the one-time setup token from <code>' + escape(filename) +
        '</code> on the portal server. The file is readable only by the portal account and is deleted after setup. You will then sign in as <code>admin</code>.</p>' +
        notice(escape(message), 'error') +
        '<form method="post" action="/setup"><label class="field">Setup token<input name="token" autocomplete="off" spellcheck="false" required></label>' +
        '<label class="field">New password<input type="password" name="password" minlength="12" maxlength="1024" autocomplete="new-password" required>' +
        '<span class="hint">At least 12 characters.</span></label>' +
        '<label class="field">Confirm password<input type="password" name="confirmation" minlength="12" maxlength="1024" autocomplete="new-password" required></label>' +
        '<button class="block">Create administrator</button></form></dialog><script src="/setup-modal.js" defer></script>';
}

const roleOptions = selected => Object.entries(roleNames).map(([role, name]) => '<option value="' + role + '"' +
    (role === selected ? ' selected' : '') + '>' + name + '</option>').join('');

function usersForm({ users, username, requireMfa, error, success }) {
    const successMessage = success ? success.message.replace('{}', '<strong>' + escape(success.user) + '</strong>') : '';
    const rows = users.map(user => {
        const name = escape(user.username);
        const self = user.username === username;
        const hidden = '<input type="hidden" name="username" value="' + name + '">';
        const { groups } = user;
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
    return pageHead('Portal users', 'Operators can access gateways with matching personal or group tags. Administrator groups grant full portal access.') +
        notice(escape(error), 'error') + notice(successMessage, 'success') +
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
        '<h2 class="section-title">' + users.length + (users.length === 1 ? ' user' : ' users') + '</h2>' + rows;
}

const groupUrl = name => '/groups' + (name ? '?group=' + encodeURIComponent(name) : '');

function groupSettingsForm(group, formValues) {
    const name = formValues?.name ?? group?.name ?? '';
    const role = formValues?.role ?? group?.role ?? 'operator';
    return '<form method="post" action="' + groupUrl(group?.name) + '" class="panel">' +
        '<h2>' + (group ? 'Group settings' : 'New group') + '</h2><div class="form-grid">' +
        '<label class="field">Group name<input name="newName" value="' + escape(name) + '" ' +
        'pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{2,63}" maxlength="64" autocomplete="off" spellcheck="false" required>' +
        '<span class="hint">3–64 characters. Use letters, digits, dots, underscores or dashes.</span></label>' +
        '<label class="field">Group role<select name="role">' + roleOptions(role) + '</select>' +
        '<span class="hint">Administrator gives every enabled member full portal access.</span></label>' +
        (group ? '' : accessTagsField(formValues?.accessTags, 'Members inherit these tags.')) +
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

function groupDetailsForm(group, members, users) {
    const actionUrl = groupUrl(group.name);
    const memberSet = new Set(members);
    const userOptions = users.filter(user => !memberSet.has(user.username)).map(user =>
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

function groupsForm({ groups, group, members, users, error, success, formValues }) {
    const list = groups.map(item => '<li><a href="' + groupUrl(item.name) + '"' +
        (item.name === group?.name ? ' aria-current="page"' : '') + '><span>' + escape(item.name) + '</span>' +
        badge(roleNames[item.role], item.role === 'admin' ? 'info' : 'neutral') + '</a></li>').join('');
    return pageHead('Groups', 'Assign portal roles and share gateway access tags with group members.') +
        notice(escape(error), 'error') + notice(escape(success), 'success') +
        '<div class="split"><aside class="panel group-list"><div class="panel-head"><h2>All groups</h2>' +
        '<a class="button small" href="/groups">New group</a></div>' +
        (list ? '<ul class="nav-list">' + list + '</ul>' : '<p class="muted">No groups yet.</p>') + '</aside>' +
        '<div class="stack">' + groupSettingsForm(group, formValues) + (group ? groupDetailsForm(group, members, users) : '') + '</div></div>';
}

function groupedKey(key) {
    return key.match(/.{1,4}/g).join(' ');
}

function accountView({
    username, role, error, success, mfa, requireMfa, setup, sessionEntries, canSignOutOthers, idleMinutes, sessionHours
}) {
    const sessionRows = sessionEntries.map(entry => '<tr><td>' + escape(entry.created) + '</td><td>' +
        escape(entry.lastSeen) + '</td><td>' + escape(entry.source) + '</td><td>' + escape(entry.agent || 'Unknown') +
        '</td><td>' + (entry.isCurrent ? badge('This session', 'info') : '') + '</td></tr>').join('');
    let mfaSection;
    if (setup) {
        mfaSection = '<ol class="steps"><li>Open Microsoft Authenticator or another authenticator app and add an account by entering a setup key.</li>' +
            '<li>Account: <code>' + escape(username) + '</code> · Key: <code class="secret-key">' + escape(groupedKey(setup.key)) +
            '</code> · Type: time-based</li><li>Enter the 6-digit code the app shows.</li></ol>' +
            '<details><summary>Setup link for apps that accept otpauth URLs</summary><pre><code>' +
            escape(setup.uri) + '</code></pre></details>' +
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
    return pageHead('Account', 'Signed in as <strong>' + escape(username) +
        '</strong> · ' + roleNames[role]) +
        notice(escape(error), 'error') + notice(success, 'success') +
        '<section class="panel"><h2>Two-step verification</h2>' + mfaSection + '</section>' +
        '<section class="panel"><div class="panel-head"><h2>Active sessions</h2>' + (canSignOutOthers ?
            '<form method="post" action="/account/sessions"><input type="hidden" name="action" value="others">' +
            '<button class="button secondary small">Sign out other sessions</button></form>' : '') + '</div>' +
        '<p class="muted">Sessions end after ' + idleMinutes + ' minutes without activity and ' + sessionHours + ' hours at most.</p>' +
        '<div class="table-wrap"><table><thead><tr><th>Signed in</th><th>Last activity</th><th>Source</th><th>Browser</th><th><span class="sr-only">Current</span></th></tr></thead><tbody>' +
        sessionRows + '</tbody></table></div></section>' +
        '<section class="panel narrow"><h2>Change password</h2>' +
        '<form method="post" action="/password"><input type="hidden" name="username" value="' + escape(username) + '" autocomplete="username">' +
        '<label class="field">Current password<input type="password" name="current" autocomplete="current-password" required></label>' +
        '<label class="field">New password<input type="password" name="password" minlength="12" autocomplete="new-password" required>' +
        '<span class="hint">At least 12 characters. All your sessions are signed out after the change.</span></label>' +
        '<label class="field">Confirm new password<input type="password" name="confirmation" minlength="12" autocomplete="new-password" required></label>' +
        '<div class="actions"><button>Change password</button></div></form></section>';
}

function mfaPage(message) {
    return '<section class="auth-card"><h1>Gateway Access</h1><p class="lead">Two-step verification</p>' +
        notice(escape(message), 'error') +
        '<form method="post" action="/login/mfa"><label class="field">Verification code' +
        '<input name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" autofocus required>' +
        '<span class="hint">Enter the 6-digit code from your authenticator app.</span></label>' +
        '<button class="block">Verify</button></form>' +
        '<p class="muted small"><a href="/">Start over</a></p></section>';
}

function loginPage(message, username) {
    return '<section class="auth-card"><h1>Gateway Access</h1><p class="lead">Sign in to the portal</p>' +
        notice(escape(message), 'error') +
        '<form method="post" action="/login"><label class="field">Username' +
        '<input name="username" value="' + escape(username) + '" autocomplete="username" spellcheck="false" autocapitalize="none" required' +
        (username ? '' : ' autofocus') + '></label>' +
        '<label class="field">Password<input type="password" name="password" autocomplete="current-password" required' + (username ? ' autofocus' : '') +
        '></label><button class="block">Sign in</button></form>' +
        '<p class="muted small">Each gateway may ask for its own credentials after you open it.</p></section>';
}

module.exports = { setupPage, usersForm, groupsForm, groupUrl, accountView, mfaPage, loginPage };
