'use strict';

// RFC 6238 time-based one-time passwords (SHA-1, 6 digits, 30-second steps), compatible with
// Microsoft Authenticator, Google Authenticator and other standard authenticator apps.
const { createHmac, randomBytes, timingSafeEqual } = require('node:crypto');

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const stepSeconds = 30;

function base32(buffer) {
    let bits = 0;
    let value = 0;
    let output = '';
    for (const byte of buffer) {
        value = (value << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            output += alphabet[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
    return output;
}

function newSecret() {
    return randomBytes(20);
}

function code(secret, step) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const hmac = createHmac('sha1', secret).update(counter).digest();
    const offset = hmac[hmac.length - 1] & 15;
    const number = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1000000;
    return String(number).padStart(6, '0');
}

function currentStep(now = Date.now()) {
    return Math.floor(now / 1000 / stepSeconds);
}

// Returns the matched time step (to block replay of the same code), or null.
function verify(secret, supplied, lastStep, now = Date.now()) {
    if (typeof supplied !== 'string') return null;
    const candidate = supplied.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(candidate)) return null;
    const step = currentStep(now);
    for (const drift of [0, -1, 1]) {
        const tried = step + drift;
        if (lastStep !== null && lastStep !== undefined && tried <= lastStep) continue;
        if (timingSafeEqual(Buffer.from(code(secret, tried)), Buffer.from(candidate))) return tried;
    }
    return null;
}

function otpauthUri(secret, account, issuer = 'Gateway Access') {
    return 'otpauth://totp/' + encodeURIComponent(issuer + ':' + account) + '?' + new URLSearchParams({
        secret: base32(secret), issuer, algorithm: 'SHA1', digits: '6', period: String(stepSeconds)
    });
}

module.exports = { newSecret, base32, code, currentStep, verify, otpauthUri };
