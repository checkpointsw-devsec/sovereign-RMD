'use strict';

const { escape, pageHead, notice, badge, accessTagsField, accessTagsText, enrollmentTabs } = require('./common');

function bundleActions(filename) {
    const hidden = '<input type="hidden" name="location" value="data"><input type="hidden" name="filename" value="' + escape(filename) + '">';
    return '<div class="actions"><form method="post" action="/enrollment-bundles">' + hidden +
        '<button name="action" value="download" class="button small">Download bundle</button></form>' +
        '<form method="post" action="/enrollment-bundles">' + hidden +
        '<button name="action" value="delete" class="button ghost small">Delete from server</button></form></div>';
}

function relayKeyRemovalPending(id) {
    const back = ['/enrollment-tokens', 'Individual tokens'];
    return pageHead('Relay key removal pending', '', '', back) + '<section class="panel">' +
        notice('Finish removing the previous relay key before re-enrolling this gateway.', 'warn') +
        '<a class="button" href="/unregister?id=' + encodeURIComponent(id) + '">Retry relay key removal</a></section>';
}

function enrollmentTokenForm({ id, name, registered, revoked, hasToken, accessTags, error, bundle, defaultEnrollmentPort }) {
    const action = revoked ? 'Prepare re-enrollment' : hasToken ? 'Replace enrollment token' : 'Set enrollment token';
    const tagSettings = (registered ? '/gateway' : '/enrollment-profiles') + '?id=' + encodeURIComponent(id);
    let confirmation = '';
    const back = ['/enrollment-tokens', 'Individual tokens'];
    if (revoked) {
        confirmation = notice('This gateway was unregistered. Use a fresh secret, then transfer and run the updated gateway bundle.', 'warn') +
            '<label class="check"><input type="checkbox" name="replace" value="yes" required> I understand — prepare re-enrollment</label>';
    } else if (hasToken) {
        confirmation = notice('Connectors using the previous token disconnect on their next lease check. Transfer and run the updated bundle afterwards.', 'warn') +
            '<label class="check"><input type="checkbox" name="replace" value="yes" required> I understand — replace the current token</label>';
    }
    return pageHead(action, escape(name) + ' · <code>' + escape(id) + '</code>', '', back) +
        notice(escape(error), 'error') +
        '<form method="post" action="/enrollment-tokens?id=' + encodeURIComponent(id) + '" class="stack">' +
        '<section class="panel"><h2><span class="step">1</span>Gateway secret</h2>' +
        '<label class="field wide">Secret<input id="enrollment-secret" type="password" name="secret" autocomplete="new-password" pattern="[0-9A-Fa-f]{64}" ' +
        'minlength="64" maxlength="64" aria-describedby="secret-format" spellcheck="false" required>' +
        '<span class="hint" id="secret-format">Exactly 64 hexadecimal characters. Generate one here, or paste your own.</span></label>' +
        '<div class="actions"><button type="button" class="button secondary" id="generate-enrollment-secret">Generate</button>' +
        '<button type="button" class="button secondary" id="copy-enrollment-secret" disabled>Copy secret</button>' +
        '<span id="enrollment-secret-status" class="hint" role="status"></span></div></section>' +
        '<section class="panel"><h2><span class="step">2</span>Bundle</h2><div class="form-grid">' +
        '<label class="field">Bundle filename<input name="bundleFilename" value="' + escape(bundle.filename) +
        '" maxlength="100" aria-describedby="bundle-filename-hint" spellcheck="false" required>' +
        '<span class="hint" id="bundle-filename-hint">Saved on the portal server in <code>data/enrollments</code>. Must end in <code>-enroll.sh</code>.</span></label>' +
        '<label class="field">Enrollment HTTPS URL<input name="bundleOrigin" type="url" value="' + escape(bundle.origin) +
        '" placeholder="https://portal.example.net:' + defaultEnrollmentPort + '" maxlength="300" aria-describedby="bundle-origin-hint">' +
        '<span class="hint" id="bundle-origin-hint">Optional. Leave blank to reuse the existing bundle URL or the listener address.</span></label>' +
        '</div><dl class="mapping"><dt>Access tags</dt><dd>' + accessTagsText(accessTags) +
        ' <a href="' + tagSettings + '">Edit access tags</a></dd></dl></section>' +
        '<section class="panel"><h2><span class="step">3</span>Save</h2>' + confirmation +
        '<div class="actions"><button>' + action + '</button><a class="button ghost" href="/enrollment-tokens">Cancel</a></div></section>' +
        '</form><script src="/enrollment-token.js" defer></script>';
}

function enrollmentTokensPage({ savedBundle, rows, pageNumber, more }) {
    const status = savedBundle ?
        notice('Enrollment token saved for <strong>' + escape(savedBundle.gatewayId) + '</strong>. Bundle written to <code>data/enrollments/' +
        escape(savedBundle.filename) + '</code>. Download it, transfer it to the gateway over a trusted channel, then delete it from the server.', 'success') +
        (savedBundle.showActions ? bundleActions(savedBundle.filename) : '') : '';
    const tableRows = rows.map(({ id: gatewayId, name, revoked, hasToken, canRemove }) => {
        const state = revoked ? badge('Unregistered', 'danger') : hasToken ? badge('Token set', 'ok') : badge('Token needed', 'warn');
        const action = revoked ? 'Prepare re-enrollment' : hasToken ? 'Replace token' : 'Set token';
        const remove = canRemove ? ' <a class="button danger-ghost small" href="/gateway-remove?' +
            escape(new URLSearchParams({ id: gatewayId, from: 'tokens' })) + '">Remove</a>' : '';
        return '<tr><td>' + escape(name) + '</td><td><code>' +
            escape(gatewayId) + '</code></td><td>' + state + '</td><td class="row-actions"><a class="button small' +
            (hasToken && !revoked ? ' secondary' : '') + '" href="/enrollment-tokens?id=' + encodeURIComponent(gatewayId) +
            '">' + action + '</a>' + remove + '</td></tr>';
    }).join('');
    const navigation = (pageNumber ? '<a class="button ghost small" href="/enrollment-tokens?page=' + (pageNumber - 1) + '">← Previous</a> ' : '') +
        (more ? '<a class="button ghost small" href="/enrollment-tokens?page=' + (pageNumber + 1) + '">Next →</a>' : '');
    return pageHead('Enrollment', 'Individual scripts with a separate secret for each gateway profile.') +
        enrollmentTabs('tokens', true) + status +
        (tableRows ? '<div class="table-wrap"><table><thead><tr><th>Gateway</th><th>ID</th><th>Token</th><th><span class="sr-only">Action</span></th></tr></thead><tbody>' +
            tableRows + '</tbody></table></div>' :
            '<section class="panel empty"><p>No gateway profiles yet.</p><a class="button" href="/enrollment-profiles">Create a gateway profile</a></section>') +
        (navigation ? '<nav class="pagination" aria-label="Profile pages">' + navigation + '</nav>' : '');
}

function enrollmentSettingsPage({ saved, automatic, listener, relayPublicKey, identityModes, defaultEnrollmentPort, message, status }) {
    const keyAuth = saved?.relay_auth === 'key';
    const field = (labelText, input, hint = '') => '<label class="field">' + labelText + input +
        (hint ? '<span class="hint">' + hint + '</span>' : '') + '</label>';
    const listenerState = listener ?
        notice('Enrollment listener running on <code>' + escape(listener.listenHost) + ':' + listener.port + '</code>.', 'success') :
        notice('The enrollment listener is not running. Save these settings, then restart the portal.', 'warn');
    return pageHead('Enrollment',
        'Configure how gateways enroll. Use the global bundle for many gateways, or individual tokens per gateway profile.') +
        enrollmentTabs('settings', Boolean(listener)) + notice(escape(message), status >= 400 ? 'error' : 'success') + listenerState +
        '<form method="post" action="/enrollment-settings" class="stack">' +
        '<section class="panel"><h2>HTTPS enrollment listener</h2>' +
        '<p class="muted">Gateways call this endpoint to enroll and renew their lease. Changes apply after a portal restart.</p><div class="form-grid">' +
        field('Listen IP', '<input name="listenHost" value="' + escape(saved?.listen_host || '127.0.0.1') + '" spellcheck="false" required>') +
        field('HTTPS port', '<input type="number" name="port" min="1" max="65535" value="' + escape(saved?.port || defaultEnrollmentPort) + '" required>') +
        field('TLS certificate path', '<input name="tlsCertFile" value="' + escape(saved?.tls_cert_file || '') + '" spellcheck="false" required>',
            'Absolute path to the PEM certificate.') +
        field('TLS private key path', '<input name="tlsKeyFile" value="' + escape(saved?.tls_key_file || '') + '" spellcheck="false" required>',
            'Absolute path to the matching private key.') +
        field('Enrollment CA path (optional)', '<input name="enrollmentCaFile" value="' +
            escape(saved?.enrollment_ca_file || '') + '" spellcheck="false">', 'Included in bundles when the certificate chains to a private CA.') +
        '</div></section>' +
        '<section class="panel"><h2>SSH relay</h2>' +
        '<p class="muted">The portal signs in here to install and remove each gateway’s restricted tunnel key. Changing the relay can affect existing gateways.</p><div class="form-grid">' +
        field('Relay platform', '<select name="platform"><option value="Windows"' + (saved?.relay_platform === 'Windows' ? ' selected' : '') +
            '>Windows</option><option value="Linux"' + (saved?.relay_platform === 'Linux' ? ' selected' : '') + '>Linux</option></select>') +
        field('Relay account', '<input name="target" value="' + escape(saved?.relay_target || '') + '" placeholder="tunnel@relay.example.net" spellcheck="false" required>',
            'Format: user@host') +
        field('Relay host public key path', '<input name="hostPublicKeyFile" value="' + escape(saved?.relay_host_public_key_file || '') + '" spellcheck="false" required>',
            'Obtain it from the relay’s trusted console.') +
        field('Sign-in method', '<select name="relayAuth"><option value="key"' + (keyAuth ? ' selected' : '') +
            '>Portal SSH key (recommended)</option><option value="password"' + (keyAuth ? '' : ' selected') + '>Password</option></select>',
            'With the key, the relay can turn off password sign-in for the tunnel account.') +
        field('Relay password', '<input type="password" name="relayPassword" autocomplete="new-password">',
            keyAuth ? 'Not used with key sign-in.' : saved ? 'Leave blank to keep the current password.' : 'Stored encrypted in the portal database.') +
        '</div><h3>Portal SSH key</h3><p class="muted">Add this line to <code>authorized_keys</code> of the relay tunnel account. ' +
        'Prefix it with <code>from="&lt;portal IP&gt;"</code> to accept it only from the portal server.</p>' +
        '<pre><code>' + escape(relayPublicKey) + '</code></pre></section>' +
        '<section class="panel"><h2>Global reusable enrollment</h2>' +
        '<p class="muted">One bundle enrolls many gateways and assigns identities and ports automatically. Regenerate the bundle after changing these settings.</p>' +
        '<label class="check"><input type="checkbox" name="automaticEnabled" value="yes"' + (automatic.enabled ? ' checked' : '') +
        '> Enable global reusable enrollment</label>' +
        '<label class="check"><input type="checkbox" name="allowGlobalReenrollment" value="yes"' +
        (automatic.allow_reenrollment ? ' checked' : '') + '> Allow global re-enrollment of revoked gateways</label>' +
        notice('To restore a revoked gateway with a reusable bundle, the gateway must retain its device credential. ' +
            'If the credential was lost, issue an individual replacement bundle.') +
        '<h3>Gateway identity</h3><div class="form-grid">' +
        field('Identity source', '<select name="identityMode">' + identityModes.map(mode =>
            '<option value="' + mode + '"' + (automatic.identity_mode === mode ? ' selected' : '') + '>' +
            ({ 'public-ipv4': 'Public IPv4 address', 'interface-ipv4': 'IPv4 address of selected interface',
                'interface-mac': 'MAC address of selected interface' })[mode] + '</option>').join('') + '</select>',
            'MAC 00:1C:7F:CB:F4:60 → <code>gw7fcbf460</code> · IPv4 192.168.10.82 → <code>gw192-168-10-82</code>') +
        field('Interface name', '<input name="interfaceName" value="' + escape(automatic.interface_name) + '" maxlength="32" spellcheck="false" required>',
            'For example Mgmt or eth1. Collisions get a unique suffix; identities never change later.') +
        '</div><h3>Gateway web UI defaults</h3><div class="form-grid">' +
        field('HTTPS hostname', '<input name="automaticWebHost" value="' + escape(automatic.web_host) + '" spellcheck="false" required>',
            'A name on the gateway’s HTTPS certificate.') +
        field('HTTPS port', '<input type="number" name="automaticWebPort" min="1" max="65535" value="' + automatic.web_port + '" required>') +
        '</div><h3>Port allocation</h3><p class="muted">Each gateway reserves three ports from this range (browser, HTTPS tunnel, SSH tunnel).</p><div class="form-grid">' +
        field('First port', '<input type="number" name="portStart" min="1024" max="65535" value="' + automatic.port_start + '" required>') +
        field('Last port', '<input type="number" name="portEnd" min="1024" max="65535" value="' + automatic.port_end + '" required>') +
        '</div></section>' +
        '<div class="form-footer"><button>Save settings</button><span class="muted">Listener and relay changes apply after a restart.</span></div></form>';
}

function automaticEnrollmentUnavailable() {
    return pageHead('Enrollment') + enrollmentTabs('automatic', false) + '<section class="panel">' +
        notice('The enrollment listener is not running. Configure the enrollment settings and restart the portal first.', 'warn') +
        '<a class="button" href="/enrollment-settings">Open enrollment settings</a></section>';
}

function automaticEnrollmentPage({ enabled, allowReenrollment, hasToken, expired, expiresAt, accessTags, identityMode, interfaceName,
    defaultEnrollmentPort, message, status }) {
    return pageHead('Enrollment', 'One reusable bundle enrolls many gateways. Each gateway generates its own private key and device credential.') +
        enrollmentTabs('automatic', true) + notice(escape(message), status >= 400 ? 'error' : 'success') +
        '<section class="panel"><h2>Status</h2><dl class="mapping">' +
        '<dt>Global enrollment</dt><dd>' + (enabled ? badge('Enabled', 'ok') : badge('Disabled', 'neutral') +
            ' <a href="/enrollment-settings">Enable in Settings</a>') + '</dd>' +
        '<dt>Re-enroll revoked gateways</dt><dd>' + (allowReenrollment ? badge('Allowed', 'warn') : badge('Not allowed', 'neutral')) + '</dd>' +
        '<dt>Reusable secret</dt><dd>' + (!hasToken ? badge('Not set', 'warn') :
            expired ? badge('Expired ' + expiresAt, 'danger') :
            badge('Active', 'ok') + (expiresAt ? ' until ' + escape(expiresAt) : ' · no expiry')) + '</dd>' +
        (hasToken ? '<dt>Bundle access tags</dt><dd>' + accessTagsText(accessTags) + '</dd>' : '') +
        '<dt>Identity source</dt><dd>' + escape(identityMode) + ' on <code>' + escape(interfaceName) + '</code></dd></dl>' +
        notice('<strong>Protect the bundle:</strong> anyone holding it can enroll new gateways' +
            (allowReenrollment ? ' and restore revoked ones' : '') + ' until it expires or you revoke it.', 'warn') +
        (hasToken ? '<form method="post" action="/automatic-enrollment" class="inline-form">' +
            '<input type="hidden" name="action" value="revoke"><p class="muted">Stops new enrollments with every copy of the current bundle. ' +
            'Enrolled gateways keep working with their own device credentials.</p>' +
            '<button class="button danger-ghost">Revoke reusable bundle now</button></form>' : '') + '</section>' +
        '<form method="post" action="/automatic-enrollment" class="stack">' +
        '<section class="panel"><h2><span class="step">1</span>Reusable secret</h2>' +
        '<label class="field wide">Secret<input id="enrollment-secret" type="password" name="secret" pattern="[0-9A-Fa-f]{64}" ' +
        'minlength="64" maxlength="64" autocomplete="new-password" spellcheck="false" aria-describedby="automatic-secret-hint" required>' +
        '<span class="hint" id="automatic-secret-hint">Exactly 64 hexadecimal characters. Must differ from every device credential.</span></label>' +
        '<div class="actions"><button type="button" class="button secondary" id="generate-enrollment-secret">Generate</button>' +
        '<button type="button" class="button secondary" id="copy-enrollment-secret" disabled>Copy secret</button>' +
        '<span id="enrollment-secret-status" class="hint" role="status"></span></div></section>' +
        '<section class="panel"><h2><span class="step">2</span>Bundle</h2><div class="form-grid">' +
        '<label class="field">Bundle filename<input name="filename" value="automatic-enroll.sh" spellcheck="false" required>' +
        '<span class="hint">Saved on the portal server in <code>data/enrollments</code>. Must end in <code>-enroll.sh</code>.</span></label>' +
        '<label class="field">Enrollment HTTPS URL<input name="origin" type="url" placeholder="https://portal.example.net:' + defaultEnrollmentPort + '">' +
        '<span class="hint">The address gateways use to reach the enrollment listener.</span></label>' +
        '<label class="field">Bundle valid for<select name="validity">' + [['1', '1 day'], ['7', '7 days'], ['30', '30 days'], ['90', '90 days']]
            .map(([value, text]) => '<option value="' + value + '"' + (value === '7' ? ' selected' : '') + '>' + text + '</option>').join('') +
        '</select><span class="hint">After this, the bundle stops enrolling new gateways. Re-enrollment of revoked gateways stops too.</span></label>' +
        accessTagsField(accessTags, 'New gateways receive these tags. Rerunning the current bundle adds these tags to existing automatic gateways.') +
        '</div></section>' +
        '<section class="panel"><h2><span class="step">3</span>Save</h2>' +
        '<p class="muted">Saving replaces the reusable secret. Previously distributed bundles stop working for new enrollments; ' +
        'already enrolled gateways keep their device credentials.</p>' +
        '<label class="check"><input type="checkbox" name="confirm" value="yes" required> Replace the reusable enrollment secret</label>' +
        '<div class="actions"><button>Save reusable bundle</button></div></section>' +
        '</form><script src="/enrollment-token.js" defer></script>';
}

function automaticEnrollmentSaved({ filename, bundlePath, expiresAt }) {
    return pageHead('Enrollment') + enrollmentTabs('automatic', true) +
        notice('Reusable bundle saved: ' + escape(bundlePath) + '. It enrolls gateways until ' +
            escape(expiresAt) + '.', 'success') + '<section class="panel"><h2>Next steps</h2><ol class="steps">' +
        '<li>Download the bundle and copy it to each gateway over a trusted channel (for example SCP to Expert mode).</li>' +
        '<li>On each gateway run <code>sh ' + escape(filename) + '</code>. It creates its own key and device credential.</li>' +
        '<li>Delete the bundle from the server when the rollout is done, or revoke it on this page.</li></ol>' +
        bundleActions(filename) + '</section>';
}

function bundleFilesPage({ files, showIndividualTokens, message, status }) {
    const rows = files.map(file => {
        const hidden = '<input type="hidden" name="location" value="' + file.location + '"><input type="hidden" name="filename" value="' + escape(file.name) + '">';
        return '<tr><td><code>' + escape(file.name) + '</code></td><td>' + (file.location === 'data' ? 'data/enrollments' :
            badge('Project folder (old location)', 'warn')) + '</td><td>' + Math.ceil(file.size / 1024) + ' KB</td><td>' +
            escape(file.modifiedAt) + '</td><td class="row-actions"><form method="post" action="/enrollment-bundles">' + hidden +
            '<button name="action" value="download" class="button small secondary">Download</button></form>' +
            '<form method="post" action="/enrollment-bundles">' + hidden +
            '<button name="action" value="delete" class="button small danger-ghost">Delete</button></form></td></tr>';
    }).join('');
    return pageHead('Enrollment', 'Bundles contain enrollment secrets. Download them to transfer to gateways, then delete them from the server.') +
        enrollmentTabs('bundles', showIndividualTokens) + notice(escape(message), status >= 400 ? 'error' : 'success') +
        (rows ? '<div class="table-wrap"><table><thead><tr><th>File</th><th>Location</th><th>Size</th><th>Modified</th>' +
            '<th><span class="sr-only">Actions</span></th></tr></thead><tbody>' + rows + '</tbody></table></div>' :
            '<section class="panel empty"><p>No bundle files on the server.</p></section>');
}

function enrollmentProfilesPage({ id, saved, profile, registered, rows, pageNumber, more, showIndividualTokens, message }) {
    const list = rows.map(row => '<li><a href="/enrollment-profiles?id=' + encodeURIComponent(row.id) + '"' +
        (row.id === id ? ' aria-current="page"' : '') + '><span>' + escape(row.name || row.id) + '</span><code>' + escape(row.id) + '</code>' +
        (row.registered ? badge('Registered', 'info') : '') + '</a></li>').join('');
    const navigation = (pageNumber ? '<a class="button ghost small" href="/enrollment-profiles?page=' + (pageNumber - 1) + '">← Previous</a> ' : '') +
        (more ? '<a class="button ghost small" href="/enrollment-profiles?page=' + (pageNumber + 1) + '">Next →</a>' : '');
    const portField = (name, labelText, hint) => '<label class="field">' + labelText + '<input type="number" name="' + name +
        '" min="1" max="65535" value="' + escape(profile?.[name] || '') + '"' + (registered ? ' readonly' : '') + ' required>' +
        '<span class="hint">' + hint + '</span></label>';
    const deleteForm = saved && !registered ? '<form method="post" action="/enrollment-profiles" class="danger-zone">' +
        '<input type="hidden" name="id" value="' + escape(id) + '"><input type="hidden" name="action" value="delete">' +
        '<h3>Delete profile</h3><label class="check"><input type="checkbox" required> Permanently delete profile ' + escape(id) + '</label>' +
        '<button class="button danger">Delete profile</button></form>' : '';
    return pageHead('Enrollment', 'A profile defines one gateway’s identity and ports for individual enrollment.') +
        enrollmentTabs('profiles', showIndividualTokens) + notice(escape(message), 'error') +
        '<div class="split"><aside class="panel profile-list"><div class="panel-head"><h2>Profiles</h2>' +
        '<a class="button small" href="/enrollment-profiles">New profile</a></div>' +
        (list ? '<ul class="nav-list">' + list + '</ul>' : '<p class="muted">No profiles yet.</p>') +
        (navigation ? '<nav class="pagination">' + navigation + '</nav>' : '') + '</aside>' +
        '<div class="stack"><form method="post" action="/enrollment-profiles" class="panel">' +
        '<h2>' + (saved ? 'Edit ' + escape(profile?.name || id) : 'New gateway profile') + '</h2>' +
        (registered ? notice('This gateway is registered. Its identity and ports are locked. ' +
            '<a href="/gateway?id=' + encodeURIComponent(id) + '">Manage its access tags</a>.', 'info') : '') +
        '<h3>Identity</h3><div class="form-grid">' +
        '<label class="field">Gateway ID<input name="id" value="' + escape(id) + '" pattern="[A-Za-z0-9][A-Za-z0-9-]*" spellcheck="false" required' +
        (saved ? ' readonly' : '') + '><span class="hint">Lowercase letters, digits and dashes. Cannot be changed later.</span></label>' +
        '<label class="field">Display name<input name="name" value="' + escape(profile?.name || '') + '"' + (registered ? ' readonly' : '') + ' required></label>' +
        (registered ? '' : accessTagsField(profile?.accessTags, 'The gateway receives these tags when it registers.')) +
        '</div><h3>Gateway web UI</h3><div class="form-grid">' +
        '<label class="field">HTTPS hostname<input name="webHost" value="' + escape(profile?.webHost || '') + '" spellcheck="false"' +
        (registered ? ' readonly' : '') + ' required><span class="hint">A name on the gateway’s HTTPS certificate.</span></label>' +
        portField('webPort', 'HTTPS port on the gateway', 'For example 443 or 4434.') +
        '<label class="field">Gateway CA path (optional)<input name="webCaFile" value="' +
        escape(profile?.webCaFile || '') + '" spellcheck="false"><span class="hint">Absolute path to a PEM file for a private CA.</span></label>' +
        '</div><h3>Ports</h3><p class="muted">Browser and tunnel ports must be unique across all gateways and differ from the portal ports.</p><div class="form-grid">' +
        portField('browserPort', 'Local browser port', 'Where the browser opens this gateway’s web UI.') +
        portField('webTunnelPort', 'HTTPS tunnel port', 'Loopback port carrying the gateway web UI.') +
        portField('sshTunnelPort', 'SSH tunnel port', 'Loopback port carrying the gateway SSH service.') +
        portField('reportRelayPort', 'Relay address-report port', 'Relay port for private address reports, for example 18080.') +
        '</div><div class="form-footer"><button name="action" value="save">Save profile</button>' +
        (saved && showIndividualTokens ? '<a class="button ghost" href="/enrollment-tokens?id=' + encodeURIComponent(id) + '">Enrollment token →</a>' : '') +
        '</div></form>' + deleteForm + '</div></div>';
}

module.exports = {
    relayKeyRemovalPending, enrollmentTokenForm, enrollmentTokensPage, enrollmentSettingsPage,
    automaticEnrollmentUnavailable, automaticEnrollmentPage, automaticEnrollmentSaved, bundleFilesPage, enrollmentProfilesPage
};
