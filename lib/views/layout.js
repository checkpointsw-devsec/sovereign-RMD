'use strict';

const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { escape, roleNames } = require('./common');

const layout = readFileSync(join(__dirname, 'layout.html'), 'utf8').trimEnd();
const brandMark = '<svg class="brand-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' +
    '<path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/>' +
    '<path d="m8.5 12 2.5 2.5 4.5-5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';

function topbar(user, section) {
    if (!user) return '<header class="topbar"><span class="brand">' + brandMark + 'Gateway Access</span></header>';
    const items = [['gateways', '/', 'Gateways']];
    if (user.role === 'admin') {
        items.push(['enrollment', '/enrollment-settings', 'Enrollment'], ['users', '/users', 'Users'], ['groups', '/groups', 'Groups'],
            ['audit', '/audit', 'Audit log'], ['alerts', '/alerts', 'Alerts']);
    }
    const links = items.map(([key, href, text]) =>
        '<a href="' + href + '"' + (key === section ? ' aria-current="page"' : '') + '>' + text + '</a>').join('');
    return '<header class="topbar"><a class="brand" href="/">' + brandMark + 'Gateway Access</a>' +
        '<nav class="main-nav" aria-label="Main">' + links + '</nav>' +
        '<div class="account"><a href="/password"' + (section === 'account' ? ' aria-current="page"' : '') +
        ' title="Account and password">' + escape(user.username) + ' <span class="role">' + roleNames[user.role] + '</span></a>' +
        '<form method="post" action="/logout"><button class="button ghost small">Sign out</button></form></div></header>';
}

function pageTitle(content) {
    const heading = /<h1[^>]*>([\s\S]*?)<\/h1>/.exec(content)?.[1].replace(/<[^>]*>/g, '').trim();
    return heading && heading !== 'Gateway Access' ? heading + ' · Gateway Access' : 'Gateway Access';
}

function renderLayout(content, { user, section, title, bodyClass, wide }) {
    const parts = {
        title: title ? escape(title) + ' · Gateway Access' : pageTitle(content),
        bodyClass: bodyClass ? ' class="' + escape(bodyClass) + '"' : '',
        navigation: topbar(user, section),
        mainClass: wide ? ' class="wide"' : '',
        content
    };
    // Replace slots in the trusted layout once so markup passed in as content is never interpreted as a template.
    return layout.replace(/\{\{(title|bodyClass|navigation|mainClass|content)\}\}/g, (_, key) => parts[key]);
}

module.exports = { renderLayout };
