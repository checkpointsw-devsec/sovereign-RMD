'use strict';

// Alert delivery: audit events and tunnel alerts go to a webhook, syslog (RFC 5424) and/or email.
// Settings live in the database (alert_settings); the webhook token and SMTP password are AES-256-GCM encrypted
// with data/enrollment.key. Delivery is asynchronous, one queue per channel, with a few retries; it never blocks
// or fails the action that produced the event.
const dgram = require('node:dgram');
const net = require('node:net');
const os = require('node:os');
const tls = require('node:tls');
const nodemailer = require('nodemailer');
const { loadOrCreateKey, loadKey, encryptSecret, decryptSecret } = require('./portal-database');

const tunnelEvents = new Set(['gateway_tunnel_down', 'gateway_tunnel_up', 'gateway_rekeyed']);
const warningEvent = /(?:_failed|_denied|_down|_rekeyed|_locked|_throttled|_revoked|_unregistered|_reached)$/;
const eventChoices = ['none', 'tunnel', 'all'];
const queueLimit = 1000;
const attempts = 3;
const defaults = {
    tunnelDownMinutes: 10,
    webhook: { url: '', events: 'all' },
    syslog: { host: '', port: 514, protocol: 'udp', events: 'all' },
    email: { host: '', port: 587, security: 'starttls', user: '', from: '', to: '', events: 'tunnel' }
};

class AlertError extends Error {}

const hostnamePattern = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const validHost = value => hostnamePattern.test(value) || net.isIP(value) !== 0;
const validPort = value => Number.isInteger(value) && value >= 1 && value <= 65535;
const emailPattern = /^[^\s@<>,;"]{1,64}@[^\s@<>,;"]{1,253}$/;

function severity(event) {
    return warningEvent.test(event) ? 'warning' : 'notice';
}

function summary(entry) {
    return [entry.event, entry.gatewayId && 'gateway ' + entry.gatewayId, entry.actor && 'by ' + entry.actor,
        entry.detail, entry.source && 'from ' + entry.source].filter(Boolean).join(' · ');
}

function payload(entry, origin) {
    return {
        source: 'gateway-access-portal', portal: origin, event: entry.event, severity: severity(entry.event),
        timestamp: new Date(entry.at).toISOString(), actor: entry.actor || undefined, gatewayId: entry.gatewayId || undefined,
        detail: entry.detail || undefined, sourceAddress: entry.source || undefined, text: '[Gateway Access] ' + summary(entry)
    };
}

// RFC 5424 with facility local0. TCP and TLS use octet-counting framing (RFC 6587).
function syslogMessage(entry, origin) {
    const priority = 16 * 8 + (severity(entry.event) === 'warning' ? 4 : 5);
    const host = (os.hostname() || '-').replace(/[^\x21-\x7e]/g, '').slice(0, 255) || '-';
    return '<' + priority + '>1 ' + new Date(entry.at).toISOString() + ' ' + host + ' gateway-access-portal - ' +
        entry.event + ' - ' + JSON.stringify(payload(entry, origin));
}

class Alerts {
    constructor(store, { origin = '', fetchImpl = globalThis.fetch } = {}) {
        this.store = store;
        this.origin = origin;
        this.fetch = fetchImpl;
        this.queues = { webhook: [], syslog: [], email: [] };
        this.busy = { webhook: false, syslog: false, email: false };
        this.dropped = 0;
        this.reload();
    }

    reload() {
        const row = this.store.db.prepare('SELECT * FROM alert_settings WHERE id = 1').get() || {};
        let saved = {};
        try {
            saved = JSON.parse(row.config || '{}');
        } catch {
            saved = {};
        }
        this.config = {
            tunnelDownMinutes: saved.tunnelDownMinutes ?? defaults.tunnelDownMinutes,
            webhook: { ...defaults.webhook, ...saved.webhook },
            syslog: { ...defaults.syslog, ...saved.syslog },
            email: { ...defaults.email, ...saved.email }
        };
        this.secrets = { webhookToken: row.webhook_token || null, smtpPassword: row.smtp_password || null };
        this.mailer = undefined;
    }

    settings() {
        return { ...structuredClone(this.config), webhookTokenSet: Boolean(this.secrets.webhookToken),
            smtpPasswordSet: Boolean(this.secrets.smtpPassword) };
    }

    tunnelDownMs() {
        return this.config.tunnelDownMinutes * 60000;
    }

    enabled(channel) {
        const settings = this.config[channel];
        return Boolean(channel === 'webhook' ? settings.url : settings.host) && settings.events !== 'none';
    }

    wants(channel, event) {
        if (!this.enabled(channel)) return false;
        const events = this.config[channel].events;
        return events === 'all' || (events === 'tunnel' && tunnelEvents.has(event));
    }

    secret(name) {
        const value = this.secrets[name];
        return value ? decryptSecret(loadKey(this.store.directory), value) : '';
    }

    // Validates and stores new settings. Secrets: undefined or '' keeps the stored value, clear* removes it.
    async save(input, secrets = {}) {
        const number = (value, fallback) => value === undefined || value === '' ? fallback : Number(value);
        const events = value => eventChoices.includes(value) ? value : 'none';
        const config = {
            tunnelDownMinutes: number(input.tunnelDownMinutes, defaults.tunnelDownMinutes),
            webhook: { url: String(input.webhook?.url || '').trim(), events: events(input.webhook?.events) },
            syslog: {
                host: String(input.syslog?.host || '').trim().toLowerCase(), port: number(input.syslog?.port, 514),
                protocol: ['udp', 'tcp', 'tls'].includes(input.syslog?.protocol) ? input.syslog.protocol : 'udp',
                events: events(input.syslog?.events)
            },
            email: {
                host: String(input.email?.host || '').trim().toLowerCase(), port: number(input.email?.port, 587),
                security: ['starttls', 'tls', 'none'].includes(input.email?.security) ? input.email.security : 'starttls',
                user: String(input.email?.user || '').trim(), from: String(input.email?.from || '').trim(),
                to: String(input.email?.to || '').split(/[,;\s]+/).filter(Boolean).join(', '), events: events(input.email?.events)
            }
        };
        if (!Number.isInteger(config.tunnelDownMinutes) || config.tunnelDownMinutes < 0 || config.tunnelDownMinutes > 1440) {
            throw new AlertError('Enter a tunnel-down delay between 0 (off) and 1440 minutes.');
        }
        if (config.webhook.url) {
            let url;
            try {
                url = new URL(config.webhook.url);
            } catch {
                url = undefined;
            }
            if (!url || !['https:', 'http:'].includes(url.protocol) || url.username || url.password || config.webhook.url.length > 2000) {
                throw new AlertError('Enter an http:// or https:// webhook URL without credentials (use the bearer token instead).');
            }
        }
        if (config.syslog.host && (!validHost(config.syslog.host) || !validPort(config.syslog.port))) {
            throw new AlertError('Enter a valid syslog host name or IP address and port.');
        }
        if (config.email.host) {
            const recipients = config.email.to.split(', ').filter(Boolean);
            if (!validHost(config.email.host) || !validPort(config.email.port) || !emailPattern.test(config.email.from) ||
                !recipients.length || recipients.length > 20 || !recipients.every(address => emailPattern.test(address)) ||
                config.email.user.length > 254) {
                throw new AlertError('Enter the SMTP host and port, a sender address and 1–20 recipient addresses.');
            }
        }
        const key = await loadOrCreateKey(this.store.directory);
        const encrypted = (value, clear, current) => clear ? null : value ? encryptSecret(key, value) : current;
        if ((secrets.webhookToken || '').length > 4096 || (secrets.smtpPassword || '').length > 4096) {
            throw new AlertError('Secrets must be at most 4096 characters.');
        }
        this.store.db.prepare('UPDATE alert_settings SET config = ?, webhook_token = ?, smtp_password = ? WHERE id = 1').run(
            JSON.stringify(config),
            encrypted(secrets.webhookToken, secrets.clearWebhookToken, this.secrets.webhookToken),
            encrypted(secrets.smtpPassword, secrets.clearSmtpPassword, this.secrets.smtpPassword));
        this.reload();
    }

    publish(entry) {
        for (const channel of Object.keys(this.queues)) {
            if (!this.wants(channel, entry.event)) continue;
            if (this.queues[channel].length >= queueLimit) {
                if (this.dropped++ % 100 === 0) {
                    process.stderr.write(JSON.stringify({ level: 'error', operation: 'alert_queue_full', channel }) + '\n');
                }
                continue;
            }
            this.queues[channel].push(entry);
            void this.drain(channel);
        }
    }

    async drain(channel) {
        if (this.busy[channel]) return;
        this.busy[channel] = true;
        try {
            while (this.queues[channel].length) {
                const entry = this.queues[channel].shift();
                for (let attempt = 1; attempt <= attempts; attempt++) {
                    try {
                        await this.deliver(channel, entry);
                        break;
                    } catch (error) {
                        if (attempt === attempts) {
                            // Only a code or HTTP status: library messages may echo server responses.
                            process.stderr.write(JSON.stringify({ level: 'error', operation: 'alert_delivery', channel,
                                event: entry.event, code: typeof error.code === 'string' ? error.code.slice(0, 40) : undefined,
                                status: Number.isInteger(error.status) ? error.status : undefined }) + '\n');
                        } else {
                            await new Promise(resolve => setTimeout(resolve, 1000 * attempt).unref());
                        }
                    }
                }
            }
        } finally {
            this.busy[channel] = false;
        }
    }

    deliver(channel, entry) {
        if (channel === 'webhook') return this.sendWebhook(entry);
        if (channel === 'syslog') return this.sendSyslog(entry);
        return this.sendEmail(entry);
    }

    async sendWebhook(entry) {
        const token = this.secret('webhookToken');
        const response = await this.fetch(this.config.webhook.url, {
            method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
            headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
            body: JSON.stringify(payload(entry, this.origin))
        });
        await response.arrayBuffer().catch(() => undefined);
        if (!response.ok) throw Object.assign(new Error('Webhook returned HTTP ' + response.status), { status: response.status });
    }

    sendSyslog(entry) {
        const { host, port, protocol } = this.config.syslog;
        const message = syslogMessage(entry, this.origin);
        if (protocol === 'udp') {
            return new Promise((resolve, reject) => {
                const socket = dgram.createSocket(net.isIP(host) === 6 ? 'udp6' : 'udp4');
                socket.send(Buffer.from(message), port, host, error => {
                    socket.close();
                    error ? reject(error) : resolve();
                });
            });
        }
        return new Promise((resolve, reject) => {
            const framed = Buffer.byteLength(message) + ' ' + message;
            const options = { host, port, timeout: 10000 };
            const socket = protocol === 'tls' ?
                tls.connect({ ...options, servername: net.isIP(host) ? undefined : host }) : net.connect(options);
            const fail = error => { socket.destroy(); reject(error); };
            socket.once(protocol === 'tls' ? 'secureConnect' : 'connect', () => socket.end(framed, resolve));
            socket.once('timeout', () => fail(new Error('Syslog connection timed out')));
            socket.once('error', fail);
        });
    }

    async sendEmail(entry) {
        const settings = this.config.email;
        if (!this.mailer) {
            const password = this.secret('smtpPassword');
            this.mailer = nodemailer.createTransport({
                host: settings.host, port: settings.port, secure: settings.security === 'tls',
                requireTLS: settings.security === 'starttls', ignoreTLS: settings.security === 'none',
                auth: settings.user ? { user: settings.user, pass: password } : undefined,
                connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 20000
            });
        }
        const data = payload(entry, this.origin);
        await this.mailer.sendMail({
            from: settings.from, to: settings.to,
            subject: '[Gateway Access] ' + entry.event + (entry.gatewayId ? ' - ' + entry.gatewayId : ''),
            text: Object.entries(data).filter(([key, value]) => key !== 'text' && value !== undefined)
                .map(([key, value]) => key + ': ' + value).join('\n') + '\n'
        });
    }

    // Sends one test event to every configured channel and reports the result per channel.
    async test(actor) {
        const entry = { event: 'alert_test', at: Date.now(), actor, detail: 'Test alert from the Gateway Access portal' };
        const results = {};
        for (const channel of Object.keys(this.queues)) {
            if (!this.enabled(channel)) continue;
            try {
                await this.deliver(channel, entry);
                results[channel] = 'sent';
            } catch (error) {
                results[channel] = String(error.message || error).slice(0, 200);
            }
        }
        return results;
    }
}

module.exports = { Alerts, AlertError, syslogMessage, tunnelEvents };
