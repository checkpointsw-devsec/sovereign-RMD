'use strict';

const escape = value => String(value).replace(/[&<>"']/g, char =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
const dateTime = value => value ? new Date(value).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '—';

const roleNames = { operator: 'Operator', admin: 'Administrator' };

// These fragments accept rendered markup. Views escape text before passing it in.
function pageHead(title, lead = '', actions = '', back = '') {
    return '<div class="page-head"><div>' + (back ? '<a class="back" href="' + back[0] + '">← ' + back[1] + '</a>' : '') +
        '<h1>' + title + '</h1>' + (lead ? '<p class="lead">' + lead + '</p>' : '') + '</div>' +
        (actions ? '<div class="actions">' + actions + '</div>' : '') + '</div>';
}

function notice(message, kind = 'info') {
    if (!message) return '';
    const role = kind === 'error' ? 'alert' : 'status';
    return '<p class="notice notice-' + kind + '" role="' + role + '">' + message + '</p>';
}

function badge(text, kind = 'neutral') {
    return '<span class="badge badge-' + kind + '">' + text + '</span>';
}

function accessTagsField(tags, hint) {
    return '<label class="field">Access tags<input name="accessTags" value="' + escape(tags?.join(', ') || '') +
        '" autocomplete="off" spellcheck="false" placeholder="e.g. london, ops"><span class="hint">' +
        'Separate tags with commas. ' + hint + '</span></label>';
}

function accessTagsText(tags) {
    return tags?.length ? escape(tags.join(', ')) : '<span class="muted">None</span>';
}

function enrollmentTagsText(tags) {
    return tags ? accessTagsText(tags) : '<span class="muted">Not recorded</span>';
}

function enrollmentTabs(active, showIndividualTokens) {
    const tabs = [['settings', '/enrollment-settings', 'Settings'], ['automatic', '/automatic-enrollment', 'Global bundle'],
        ['profiles', '/enrollment-profiles', 'Gateway profiles']];
    if (showIndividualTokens) tabs.push(['tokens', '/enrollment-tokens', 'Individual tokens']);
    tabs.push(['bundles', '/enrollment-bundles', 'Bundle files'], ['api', '/api-tokens', 'API tokens']);
    return '<nav class="tabs" aria-label="Enrollment">' + tabs.map(([key, href, text]) =>
        '<a href="' + href + '"' + (key === active ? ' aria-current="page"' : '') + '>' + text + '</a>').join('') + '</nav>';
}

function buttonLink(href, text, ghost = false) {
    return '<a class="button' + (ghost ? ' ghost' : '') + '" href="' + escape(href) + '">' + escape(text) + '</a>';
}

function statusPanel(title, message, actions = buttonLink('/', 'Return to gateways')) {
    return '<section class="panel narrow"><h1>' + title + '</h1><p>' + message + '</p><div class="actions">' +
        actions + '</div></section>';
}

module.exports = {
    escape, dateTime, roleNames, pageHead, notice, badge, accessTagsField, accessTagsText, enrollmentTagsText,
    enrollmentTabs, buttonLink, statusPanel
};
