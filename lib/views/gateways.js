'use strict';

const { escape, pageHead, notice, badge, accessTagsField, enrollmentTagsText } = require('./common');
const { statusDetails } = require('./gateway-lifecycle');

function certificate({ id, label, fingerprint, webHost, certificate, error, automatic, ready, canOpenWeb, httpsPort }) {
    const details = certificate ? '<dl class="mapping"><dt>Subject</dt><dd>' + escape(certificate.subject) +
        '</dd><dt>Alternative names</dt><dd>' + escape(certificate.subjectAltName || 'None') +
        '</dd><dt>Valid until</dt><dd>' + escape(certificate.validTo) +
        '</dd><dt>Tunnel SHA-256 fingerprint</dt><dd><code>' + escape(certificate.fingerprint256) + '</code></dd></dl>' : '';
    const report = fingerprint ?
        '<dl class="mapping"><dt>Gateway-reported fingerprint</dt><dd><code>' + escape(fingerprint) + '</code></dd></dl>' : '';
    const heading = pageHead('HTTPS certificate', escape(label) + ' · <code>' + escape(id) + '</code>', '', ['/', 'Gateways']) +
        notice(escape(error), 'error') +
        (certificate || report ? '<section class="panel"><h2>Certificate on the live tunnel</h2>' + details + report + '</section>' : '');
    if (automatic) {
        return heading + '<section class="panel"><h2>Trust status</h2>' + (ready ?
            notice('Trusted through gateway enrollment: the live certificate matches the enrolled fingerprint.', 'success') +
                (canOpenWeb ? '<form method="post" action="/web?id=' + encodeURIComponent(id) +
                    '" target="_blank" rel="noopener"><button>Open web UI</button></form>' : '') :
            notice('Waiting for the enrolled certificate to match the certificate on the live tunnel.', 'warn')) + '</section>';
    }
    return heading +
        '<section class="panel"><h2>Trust this certificate manually</h2>' +
        '<ol class="steps"><li>On the gateway, from a trusted console, read the fingerprint:' +
        '<pre><code>openssl s_client -connect 127.0.0.1:' + httpsPort +
        ' &lt;/dev/null 2&gt;/dev/null | openssl x509 -noout -fingerprint -sha256</code></pre></li>' +
        '<li>Compare it with the tunnel fingerprint above, then enter it below.</li></ol>' +
        '<form method="post" action="/web-certificate?id=' + encodeURIComponent(id) + '"><div class="form-grid">' +
        '<label class="field">Hostname or IPv4 address on the certificate<input name="webHost" value="' + escape(webHost) + '" maxlength="253" spellcheck="false" required></label>' +
        '<label class="field">Verified SHA-256 fingerprint<input name="fingerprint" maxlength="95" spellcheck="false" placeholder="AB:CD:…" required></label>' +
        '</div><div class="actions"><button>Trust certificate</button><a class="button ghost" href="/">Cancel</a></div></form></section>';
}

function addressCell(value) {
    return value ? escape(value) : '<span class="muted">' + (value === null ? 'Unavailable' : '—') + '</span>';
}

function publicAddressCell(address, current) {
    return addressCell(address) + (address && !current ? ' <span class="muted">(last known)</span>' : '');
}

function interfaceAddressCell(report) {
    if (!report) return '<span class="muted">—</span>';
    return escape(report.ip) + (report.current ? '' : ' <span class="muted">(last known)</span>');
}

const connectorStatusPath = 'M8 3v5m8-5v5M5 8h14M7 8v5a5 5 0 0 0 10 0V8m-5 10v3';
const tunnelStatusPath = 'M3 19v-8a9 9 0 0 1 18 0v8M7 19v-8a5 5 0 0 1 10 0v8M2 19h20';

function gatewayStatusIcon(iconPath, [message, kind]) {
    const label = escape(message);
    return '<span class="badge badge-' + kind + ' gateway-status-icon" role="img" title="' + label + '" aria-label="' + label + '">' +
        '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="' + iconPath +
        '" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>';
}

function gatewayRow({ gateway, label, olderCount, available, canOpenWeb, connectorStatus, currentTunnelStatus,
    publicIpv4Current, publicIpv6Current, interfaceStatus }, isAdmin) {
    const id = encodeURIComponent(gateway.id);
    label = escape(label);
    const name = isAdmin ? '<a href="/gateway?id=' + id + '" title="Manage ' + escape(gateway.id) + '">' + label + '</a>' :
        '<span title="' + escape(gateway.id) + '">' + label + '</span>';
    const cleanup = isAdmin && olderCount ? '<a class="gateway-cleanup-link" href="/gateway-cleanup?id=' + id + '">Clean up ' +
        olderCount + ' older</a>' : '';
    const none = '<span class="muted">—</span>';
    const connector = gatewayStatusIcon(connectorStatusPath, connectorStatus);
    const tunnel = gatewayStatusIcon(tunnelStatusPath, currentTunnelStatus ?? ['Tunnel status unavailable', 'neutral']);
    return '<tr><td class="gateway-status"><div class="gateway-status-icons">' + connector + tunnel + '</div></td>' +
        '<td class="gateway-label">' + name + cleanup + '</td>' +
        '<td>' + addressCell(gateway.hostname) + '</td><td>' + publicAddressCell(gateway.publicIpv4, publicIpv4Current) + '</td>' +
        '<td>' + publicAddressCell(gateway.publicIpv6, publicIpv6Current) + '</td><td>' + interfaceAddressCell(interfaceStatus) + '</td>' +
        '<td>' + (canOpenWeb ? '<form method="post" action="/web?id=' + id + '" target="_blank" rel="noopener">' +
            '<button class="button small">Open web UI</button></form>' : none) + '</td>' +
        '<td>' + (available ? '<a class="button secondary small" target="_blank" rel="noopener" href="/ssh?id=' + id + '">Open SSH</a>' : none) +
        '</td></tr>';
}

function gatewayTable(rows, isAdmin) {
    return '<div class="table-wrap"><table class="gateway-table"><thead><tr><th>Status</th><th>Label</th><th>Hostname</th>' +
        '<th>Public IPv4</th><th>Public IPv6</th><th>Interface IP</th><th>Web UI</th><th>SSH</th></tr></thead><tbody>' +
        rows.map(row => gatewayRow(row, isAdmin)).join('') +
        '</tbody></table></div>';
}

function manage({ gateway, label, message, status, olderCount, available, canOpenWeb, hasProfile,
    connection, tunnel, statusSummary }) {
    const id = encodeURIComponent(gateway.id);
    const actions = gateway.revoked ? (gateway.relayKeyRemovalPending ?
        '<a class="button" href="/unregister?id=' + id + '">Retry relay key removal</a>' :
        (hasProfile ? '<a class="button secondary" href="/enrollment-tokens?id=' + id + '">Prepare re-enrollment</a>' : '') +
        '<a class="button danger" href="/gateway-remove?id=' + id + '">Remove…</a>') :
        (canOpenWeb ? '<form method="post" action="/web?id=' + id + '" target="_blank" rel="noopener"><button>Open web UI</button></form>' : '') +
        (available ? '<a class="button secondary" target="_blank" rel="noopener" href="/ssh?id=' + id + '">Open SSH</a>' +
            '<a class="button ghost" href="/web-certificate?id=' + id + '">HTTPS certificate</a>' : '') +
        '<a class="button danger-ghost" href="/unregister?id=' + id + '">Unregister…</a>';
    return pageHead(escape(label), '<code>' + escape(gateway.id) + '</code>',
        '<div class="badges">' + badge(...connection) + (tunnel ? badge(...tunnel) : '') + '</div>', ['/', 'Gateways']) +
        notice(escape(message), status >= 400 ? 'error' : 'success') +
        (olderCount ? notice('This device has ' + olderCount + ' older registration' + (olderCount > 1 ? 's' : '') +
            ' from earlier enrollments. <a href="/gateway-cleanup?id=' + id + '">Clean them up</a>.', 'warn') : '') +
        '<section class="panel"><h2>Status</h2>' + statusDetails(statusSummary) + '</section>' +
        '<section class="panel"><h2>Actions</h2>' + (available && !canOpenWeb ?
            notice('Configure an isolated hostname to enable remote web access for this gateway.', 'warn') : '') +
        '<div class="actions">' + actions + '</div></section>' +
        (gateway.revoked ? '' : '<section class="panel"><h2>Display label</h2><form method="post" action="/gateway-label?id=' + id +
            '" class="inline-form"><label class="field">Display label<input name="label" value="' + escape(label) +
            '" maxlength="120" required></label><button class="button secondary">Save label</button></form></section>') +
        '<section class="panel"><h2>Gateway access</h2><dl class="mapping"><dt>Enrollment tags</dt><dd>' +
        enrollmentTagsText(gateway.enrollmentTags) + '</dd></dl><form method="post" action="/gateway-access-tags?id=' + id +
        '" class="inline-form">' + accessTagsField(gateway.accessTags, 'Operators need at least one matching tag to access this gateway.') +
        '<button class="button secondary">Save access tags</button></form></section>';
}

function dashboard({ query, isAdmin, result, rows, unregisteredId, hasEnrollmentProfile }) {
    const unregisteredNotice = unregisteredId ? notice('Gateway <strong>' + escape(unregisteredId) +
        '</strong> was unregistered and disconnected. ' + (hasEnrollmentProfile ?
        '<a href="/enrollment-tokens?id=' + encodeURIComponent(unregisteredId) + '">Re-enroll it with a fresh token</a> when needed.' :
        'Re-enroll it with the global bundle when needed.'), 'success') : '';
    const pageLink = number => '/?' + new URLSearchParams({ q: query, page: String(number) });
    const navigation = '<nav class="gateway-pagination" aria-label="Gateway pages">' +
        (result.page > 1 ? '<a class="button ghost small" href="' + escape(pageLink(result.page - 1)) + '">← Previous</a> ' : '') +
        '<span>Page ' + result.page + ' of ' + result.pageCount + ' · ' + result.total + ' gateways</span>' +
        (result.page < result.pageCount ? ' <a class="button ghost small" href="' + escape(pageLink(result.page + 1)) + '">Next →</a>' : '') + '</nav>';
    const empty = query ?
        '<section class="panel empty"><p>No gateways match your search.</p><a class="button secondary" href="/">Clear search</a></section>' :
        isAdmin ? '<section class="panel empty"><h2>No gateways registered yet.</h2>' +
            '<p>Enroll your first gateway with the global reusable bundle or an individual token.</p><a class="button" href="/enrollment-settings">Set up enrollment</a></section>' :
        '<section class="panel empty"><h2>No gateways available.</h2>' +
            '<p>Ask an administrator to assign matching access tags to your account or group.</p></section>';
    return pageHead('Gateways', query ? 'Results for “' + escape(query) + '”' :
        'Open a gateway’s web UI or an SSH terminal through its secure tunnel.',
        isAdmin ? '<a class="button secondary" href="/enrollment-settings">Enroll gateways</a>' : '') + unregisteredNotice +
        '<form method="get" action="/" class="gateway-search-form" role="search"><label class="field">Search gateways<input name="q" type="search" value="' + escape(query) +
        '" maxlength="256" placeholder="Label, gateway ID, hostname, IP or tag" autocomplete="off"></label>' +
        '<button>Search</button>' + (query ? '<a class="button ghost" href="/">Clear search</a>' : '') + '</form>' +
        (!rows.length ? empty : navigation +
        gatewayTable(rows, isAdmin) + (result.pageCount > 1 ? navigation : ''));
}

function terminal({ id, label }) {
    return '<div class="terminal-head"><a class="back" href="/">← Gateways</a><div class="terminal-bar">' +
        '<h1>SSH · ' + escape(label) + ' <button type="button" class="help-button" id="ssh-help-open" ' +
        'aria-haspopup="dialog" aria-controls="ssh-help" title="About this SSH session">?<span class="sr-only">About this SSH session</span></button></h1>' +
        '<form id="ssh" method="post" class="inline-form"><label class="field"><span class="sr-only">Linux username</span>' +
        '<input name="username" placeholder="Linux username" autocomplete="username" spellcheck="false" required></label>' +
        '<label class="field"><span class="sr-only">Linux password</span>' +
        '<input name="password" type="password" placeholder="Linux password" autocomplete="current-password" required></label>' +
        '<button type="submit" id="ssh-connect" disabled>Connect</button><p id="status" class="terminal-status" role="status">Not connected</p></form>' +
        '<noscript><p class="notice notice-warn">Enable JavaScript to open the SSH terminal.</p></noscript></div></div>' +
        '<dialog id="ssh-help" aria-labelledby="ssh-help-title"><h2 id="ssh-help-title">SSH · ' + escape(label) + '</h2>' +
        '<p><code>' + escape(id) + '</code> · signs in with the gateway’s Linux account; the host key is verified against the registered fingerprint.</p>' +
        '<div class="actions"><button type="button" id="ssh-help-close">Close</button></div></dialog><div id="terminal"></div>' +
        '<link rel="stylesheet" href="/xterm.css"><script src="/xterm.js" defer></script><script src="/xterm-fit.js" defer></script><script src="/terminal.js" defer></script>';
}

module.exports = { certificate, manage, dashboard, terminal };
