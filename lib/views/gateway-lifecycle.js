'use strict';

const { escape, pageHead, notice, badge, buttonLink } = require('./common');

function statusDetails({ enrollment, lastLease, tunnel }) {
    return '<dl class="mapping gateway-status"><dt>Enrollment</dt><dd>' + escape(enrollment) +
        '</dd><dt>Last lease</dt><dd>' + escape(lastLease) +
        '</dd><dt>Tunnel</dt><dd>' + escape(tunnel) + '</dd></dl>';
}

function removeGateway({ id, name, back, from, blocked }) {
    return pageHead('Remove gateway', escape(name) + ' · <code>' + escape(id) + '</code>', '', back) +
        '<section class="panel narrow">' +
        (blocked ? notice(blocked, 'warn') + buttonLink(back[0], 'Back', true) :
            '<p>Removing permanently deletes:</p><ul><li>the gateway record and its reserved ports,</li>' +
            '<li>its enrollment profile and token,</li><li>its automatic enrollment device binding and status.</li></ul>' +
            notice('The ID becomes free. A device with a valid bundle can enroll again as a new gateway.', 'warn') +
            '<form method="post" action="/gateway-remove?' + escape(new URLSearchParams({ id, from })) + '" class="actions">' +
            '<button class="button danger">Remove gateway</button>' + buttonLink(back[0], 'Cancel', true) + '</form>') + '</section>';
}

function cleanupPlan({ id, name, back, older }) {
    const rows = older.map(entry => '<tr><td>' + escape(entry.name) + '</td><td><code>' + escape(entry.id) +
        '</code></td><td><div class="badges">' + badge(...entry.status) + '</div></td><td>' + escape(entry.plan) + '</td></tr>').join('');
    return pageHead('Clean up older registrations', escape(name) + ' · <code>' + escape(id) +
        '</code> is the current registration of this device.', '', back) +
        (older.length ? '<div class="table-wrap"><table><thead><tr><th>Label</th><th>ID</th><th>Status</th><th>Action</th></tr></thead><tbody>' +
            rows + '</tbody></table></div><section class="panel narrow">' +
            notice('Removed registrations are deleted permanently with their profiles and reserved ports.', 'warn') +
            '<form method="post" action="/gateway-cleanup?id=' + encodeURIComponent(id) + '" class="actions">' +
            '<button class="button danger">Clean up</button>' + buttonLink(back[0], 'Cancel', true) + '</form></section>' :
            '<section class="panel empty"><p>No older registrations to clean up.</p></section>');
}

function cleanupResults({ name, back, outcomes }) {
    return pageHead('Clean up older registrations', escape(name), '', back) +
        '<div class="table-wrap"><table><thead><tr><th>ID</th><th>Result</th></tr></thead><tbody>' +
        outcomes.map(([entryId, result]) => '<tr><td><code>' + escape(entryId) + '</code></td><td>' +
            (result === 'Removed' ? badge('Removed', 'ok') : escape(result)) + '</td></tr>').join('') + '</tbody></table></div>';
}

function unregisterGateway({ id, name, retry }) {
    return pageHead(retry ? 'Retry relay key removal' : 'Unregister gateway',
        escape(name) + ' · <code>' + escape(id) + '</code>', '', ['/', 'Gateways']) +
        '<section class="panel narrow">' + (retry ?
            '<p>Portal access for this gateway is already disabled. The portal will try again to remove its restricted tunnel key from the relay.</p>' :
            '<p>Unregistering this gateway will:</p><ul><li>disable its web UI and SSH access in the portal,</li>' +
            '<li>close any open web and SSH sessions,</li><li>remove its tunnel key from the relay (for enrolled gateways),</li>' +
            '<li>stop the gateway connector at its next lease check.</li></ul>' +
            notice('The gateway ID and ports stay reserved. Re-enrolling requires a fresh token or the global bundle.', 'warn')) +
        '<form method="post" action="/unregister?id=' + encodeURIComponent(id) + '" class="actions">' +
        '<button class="button ' + (retry ? '' : 'danger') + '">' + (retry ? 'Retry key removal' : 'Unregister gateway') + '</button>' +
        buttonLink('/', 'Cancel', true) + '</form></section>';
}

function certificateActions(id) {
    return buttonLink('/web-certificate?id=' + encodeURIComponent(id), 'HTTPS certificate') +
        buttonLink('/', 'Return to gateways', true);
}

module.exports = { statusDetails, removeGateway, cleanupPlan, cleanupResults, unregisterGateway, certificateActions };
