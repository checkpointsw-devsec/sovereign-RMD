'use strict';

const { escape, dateTime, pageHead, notice, badge, enrollmentTabs } = require('./common');

const scopeLabels = {
    register: 'Register gateways', unregister: 'Unregister gateways', status: 'Read gateway status',
    gateways: 'Manage gateways (list, labels, access tags, removal)', profiles: 'Manage enrollment profiles',
    groups: 'Manage groups, access tags and memberships',
    enrollment: 'Manage enrollment settings', bundles: 'Download individual enrollment bundles',
    alerts: 'Manage alert settings', audit: 'Read the audit log',
    tokens: 'Manage API tokens (only its own scopes)', users: 'Manage portal users (administrator equivalent)'
};

function auditLog({ filters, rows, more, pageNumber }) {
    const link = number => '/audit?' + new URLSearchParams({ user: filters.actor, gateway: filters.gatewayId, event: filters.event, page: String(number) });
    const tableRows = rows.map(row => '<tr><td>' + escape(dateTime(row.at)) + '</td><td>' + escape(row.event.replaceAll('_', ' ')) +
        '</td><td>' + escape(row.actor || '—') + '</td><td>' + (row.gateway_id ? '<code>' + escape(row.gateway_id) + '</code>' : '—') +
        '</td><td>' + escape(row.source || '') + '</td><td>' + escape(row.detail || '') + '</td></tr>').join('');
    const navigation = (pageNumber ? '<a class="button ghost small" href="' + escape(link(pageNumber - 1)) + '">← Newer</a> ' : '') +
        (more ? '<a class="button ghost small" href="' + escape(link(pageNumber + 1)) + '">Older →</a>' : '');
    return pageHead('Audit log', 'Sign-ins, gateway access and every change to users, enrollment and gateways. Entries are kept for 400 days.') +
        '<form method="get" action="/audit" class="gateway-search-form" role="search">' +
        '<label class="field">User<input name="user" value="' + escape(filters.actor) + '" maxlength="64" spellcheck="false"></label>' +
        '<label class="field">Gateway ID<input name="gateway" value="' + escape(filters.gatewayId) + '" maxlength="64" spellcheck="false"></label>' +
        '<label class="field">Event starts with<input name="event" value="' + escape(filters.event) + '" maxlength="64" placeholder="portal_login" spellcheck="false"></label>' +
        '<button>Filter</button><a class="button ghost" href="/audit">Clear</a></form>' +
        (tableRows ? '<div class="table-wrap"><table><thead><tr><th>Time</th><th>Event</th><th>User</th><th>Gateway</th><th>Source</th><th>Detail</th></tr></thead><tbody>' +
            tableRows + '</tbody></table></div>' : '<section class="panel empty"><p>No matching audit entries.</p></section>') +
        (navigation ? '<nav class="pagination" aria-label="Audit pages">' + navigation + '</nav>' : '');
}

function apiTokens({ rows, scopes, showIndividualTokens, endpoint, hasLegacyToken, message, status, created }) {
    const tableRows = rows.map(row => '<tr><td>' + escape(row.name) + '</td><td>' + row.scopes.map(scope => badge(escape(scope), 'info')).join(' ') +
        '</td><td>' + escape(dateTime(row.created_at)) + ' by ' + escape(row.created_by) + '</td><td>' +
        (row.expires_at && row.expires_at <= Date.now() ? badge('Expired', 'danger') : escape(row.expires_at ? dateTime(row.expires_at) : 'Never')) +
        '</td><td>' + escape(dateTime(row.last_used_at)) + '</td><td class="row-actions"><form method="post" action="/api-tokens">' +
        '<input type="hidden" name="action" value="revoke"><input type="hidden" name="id" value="' + escape(row.id) + '">' +
        '<button class="button danger-ghost small">Revoke</button></form></td></tr>').join('');
    return pageHead('Enrollment', 'Named, scoped tokens for scripts that call the provisioning and management API.') +
        enrollmentTabs('api', showIndividualTokens) + notice(escape(message), status >= 400 ? 'error' : 'success') +
        (created ? '<section class="panel"><h2>Copy the new token now</h2>' +
            notice('This is the only time the token is shown. Store it in your secret vault (for example HashiCorp Vault or Azure Key Vault), not in a file.', 'warn') +
            '<pre><code>' + escape(created) + '</code></pre></section>' : '') +
        '<section class="panel"><h2>Endpoint</h2>' + (endpoint ?
            '<p>Scripts call <code>' + escape(endpoint) + '/api/…</code> from the portal server itself.</p>' :
            notice('Set <code>GATEWAY_API_PORT</code> to enable the loopback provisioning API. It is never served through the reverse proxy.', 'warn')) +
        (hasLegacyToken ? notice('The legacy <code>GATEWAY_REGISTRATION_TOKEN</code> environment token is also active. Replace it with a scoped token and remove it.', 'warn') : '') +
        '</section>' +
        '<details class="panel add-panel"><summary class="button">Create token</summary>' +
        '<form method="post" action="/api-tokens"><input type="hidden" name="action" value="create"><div class="form-grid">' +
        '<label class="field">Name<input name="name" maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9 ._\\-]{0,63}" placeholder="provisioning-pipeline" required></label>' +
        '<label class="field">Valid for<select name="validity"><option value="30">30 days</option><option value="90" selected>90 days</option>' +
        '<option value="365">365 days</option></select></label></div>' +
        '<fieldset class="choices"><legend>Scopes</legend>' + scopes.map(scope => '<label class="check"><input type="checkbox" name="scope" value="' +
            scope + '"' + (scope === 'register' ? ' checked' : '') + '> ' + escape(scopeLabels[scope]) +
            '</label>').join('') + '</fieldset>' +
        '<div class="actions"><button>Create token</button></div></form></details>' +
        (tableRows ? '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Scopes</th><th>Created</th><th>Expires</th><th>Last used</th>' +
            '<th><span class="sr-only">Action</span></th></tr></thead><tbody>' + tableRows + '</tbody></table></div>' :
            '<section class="panel empty"><p>No API tokens yet.</p></section>');
}

function alertSettings({ message, status, values, results }) {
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
    return pageHead('Alerts', 'Forward audit events and tunnel alerts to a webhook, syslog or email.') +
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
        '<button class="button secondary" name="action" value="test">Save and send test alert</button></div></form>';
}

module.exports = { auditLog, apiTokens, alertSettings };
