'use strict';

const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const { once } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { openDatabase } = require('../lib/portal-database');
const { Alerts, syslogMessage } = require('../lib/alerts');

function database(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'alerts-test-'));
    const store = openDatabase(directory);
    t.after(() => {
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    return store;
}

// Accepts one message per connection and records the DATA section.
function fakeSmtp(messages) {
    return net.createServer(socket => {
        let buffer = '';
        let data = false;
        let message = '';
        socket.write('220 test ESMTP\r\n');
        socket.on('data', chunk => {
            buffer += chunk;
            let index;
            while ((index = buffer.indexOf('\r\n')) >= 0) {
                const line = buffer.slice(0, index);
                buffer = buffer.slice(index + 2);
                if (data) {
                    if (line === '.') {
                        data = false;
                        messages.push(message);
                        socket.write('250 queued\r\n');
                    } else message += line + '\n';
                } else if (/^(EHLO|HELO)/i.test(line)) socket.write('250-test\r\n250 8BITMIME\r\n');
                else if (/^DATA/i.test(line)) {
                    data = true;
                    socket.write('354 go\r\n');
                } else if (/^QUIT/i.test(line)) socket.end('221 bye\r\n');
                else socket.write('250 ok\r\n');
            }
        });
    });
}

test('alert settings are validated and secrets are stored encrypted', async t => {
    const store = database(t);
    const alerts = new Alerts(store);
    await assert.rejects(alerts.save({ tunnelDownMinutes: -1 }), /tunnel-down delay/);
    await assert.rejects(alerts.save({ webhook: { url: 'https://user:pass@example.com/', events: 'all' } }), /without credentials/);
    await assert.rejects(alerts.save({ webhook: { url: 'ftp://example.com/', events: 'all' } }), /webhook URL/);
    await assert.rejects(alerts.save({ syslog: { host: 'bad host', port: 514, events: 'all' } }), /syslog host/);
    await assert.rejects(alerts.save({ email: { host: 'smtp.example.com', from: 'a@example.com', to: '', events: 'tunnel' } }), /recipient/);
    await alerts.save({ webhook: { url: 'https://hooks.example.com/a', events: 'tunnel' } },
        { webhookToken: 'webhook-secret', smtpPassword: 'smtp-secret' });
    const row = store.db.prepare('SELECT * FROM alert_settings').get();
    for (const value of [row.webhook_token, row.smtp_password]) {
        assert.doesNotMatch(Buffer.from(value).toString('latin1'), /secret/);
    }
    assert.equal(alerts.secret('webhookToken'), 'webhook-secret');
    assert.equal(alerts.settings().webhookTokenSet, true);
    assert.equal(JSON.stringify(alerts.settings()).includes('secret'), false);
    // Blank keeps the stored secret; clear removes it.
    await alerts.save({ webhook: { url: 'https://hooks.example.com/a', events: 'tunnel' } }, {});
    assert.equal(alerts.secret('webhookToken'), 'webhook-secret');
    await alerts.save({ webhook: { url: 'https://hooks.example.com/a', events: 'tunnel' } }, { clearWebhookToken: true });
    assert.equal(alerts.settings().webhookTokenSet, false);
    assert.equal(alerts.wants('webhook', 'gateway_tunnel_down'), true);
    assert.equal(alerts.wants('webhook', 'portal_login_succeeded'), false);
    assert.equal(alerts.wants('syslog', 'gateway_tunnel_down'), false);
});

test('alerts reach syslog over UDP and TCP and email over SMTP', { timeout: 20000 }, async t => {
    const store = database(t);
    const udp = dgram.createSocket('udp4');
    udp.bind(0, '127.0.0.1');
    await once(udp, 'listening');
    const datagrams = [];
    udp.on('message', message => datagrams.push(message.toString()));
    const streams = [];
    const tcp = net.createServer(socket => {
        let text = '';
        socket.on('data', chunk => { text += chunk; });
        socket.on('end', () => streams.push(text));
    }).listen(0, '127.0.0.1');
    await once(tcp, 'listening');
    const mails = [];
    const smtp = fakeSmtp(mails).listen(0, '127.0.0.1');
    await once(smtp, 'listening');
    t.after(() => {
        udp.close();
        tcp.close();
        smtp.close();
    });
    const alerts = new Alerts(store, { origin: 'https://portal.example.com' });
    await alerts.save({
        syslog: { host: '127.0.0.1', port: udp.address().port, protocol: 'udp', events: 'all' },
        email: { host: '127.0.0.1', port: smtp.address().port, security: 'none', from: 'portal@example.com',
            to: 'noc@example.com; security@example.com', events: 'tunnel' }
    });
    alerts.publish({ event: 'gateway_tunnel_down', at: Date.UTC(2026, 11, 4, 12), gatewayId: 'gw7FCBF460', detail: 'Tunnel down for 10 min' });
    alerts.publish({ event: 'portal_login_succeeded', at: Date.UTC(2026, 11, 4, 12), actor: 'admin' });
    for (let attempt = 0; attempt < 200 && (datagrams.length < 2 || mails.length < 1); attempt++) {
        await new Promise(resolve => setTimeout(resolve, 25));
    }
    assert.equal(datagrams.length, 2);
    // local0.warning for a tunnel outage, local0.notice for other events.
    assert.match(datagrams[0], /^<132>1 2026-12-04T12:00:00\.000Z \S+ gateway-access-portal - gateway_tunnel_down - \{/);
    assert.match(datagrams[1], /^<133>1 .* portal_login_succeeded /);
    assert.equal(JSON.parse(datagrams[0].slice(datagrams[0].indexOf('{'))).gatewayId, 'gw7FCBF460');
    // Email carries only tunnel alerts with this setting.
    assert.equal(mails.length, 1);
    assert.match(mails[0], /Subject: \[Gateway Access\] gateway_tunnel_down - gw7FCBF460/);
    assert.match(mails[0], /To: noc@example\.com, security@example\.com/);
    assert.match(mails[0], /detail: Tunnel down for 10 min/);

    await alerts.save({ syslog: { host: '127.0.0.1', port: tcp.address().port, protocol: 'tcp', events: 'all' } });
    const results = await alerts.test('admin');
    assert.deepEqual(results, { syslog: 'sent' });
    for (let attempt = 0; attempt < 100 && !streams.length; attempt++) await new Promise(resolve => setTimeout(resolve, 20));
    const [framed] = streams;
    const space = framed.indexOf(' ');
    assert.equal(Number(framed.slice(0, space)), Buffer.byteLength(framed.slice(space + 1)));
    assert.match(framed, / alert_test - /);
    assert.match(syslogMessage({ event: 'x', at: 0 }, ''), /^<133>1 1970-01-01T00:00:00\.000Z /);
});
