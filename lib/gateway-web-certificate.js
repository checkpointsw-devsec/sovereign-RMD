'use strict';

const tls = require('node:tls');
const { isIP } = require('node:net');

const probeTimeoutMs = 5000;
const fingerprintPattern = /^(?:[a-f0-9]{2}:){31}[a-f0-9]{2}$/i;

function probeGatewayCertificate({ webTunnelPort, webHost }) {
    return new Promise((resolve, reject) => {
        // This connection inspects the certificate only. Never send gateway requests over it.
        const socket = tls.connect({
            host: '127.0.0.1',
            port: webTunnelPort,
            servername: isIP(webHost) ? undefined : webHost,
            rejectUnauthorized: false
        });
        let finished = false;
        const timeout = setTimeout(() => finish(new Error('The gateway HTTPS certificate probe timed out.')), probeTimeoutMs);

        function finish(error, certificate) {
            if (finished) return;
            finished = true;
            clearTimeout(timeout);
            socket.destroy();
            if (error) reject(error);
            else resolve(certificate);
        }

        socket.once('error', () => finish(new Error('Could not establish HTTPS through the gateway tunnel.')));
        socket.once('close', () => finish(new Error('The gateway closed the connection before presenting a certificate.')));
        socket.once('secureConnect', () => {
            try {
                const certificate = socket.getPeerX509Certificate();
                if (certificate) return finish(null, certificate);
            } catch {
                // A malformed or unavailable certificate cannot be imported.
            }
            finish(new Error('The gateway did not present a readable HTTPS certificate.'));
        });
    });
}

function validateSelfSignedCertificate(certificate) {
    const validFrom = Date.parse(certificate.validFrom);
    const validTo = Date.parse(certificate.validTo);
    const now = Date.now();
    if (!(validFrom <= now && now <= validTo)) {
        throw new Error('The gateway HTTPS certificate is expired or not yet valid.');
    }
    if (certificate.subject !== certificate.issuer || !certificate.verify(certificate.publicKey)) {
        throw new Error('This certificate is not self-signed. Install its issuing CA certificate instead.');
    }
}

function certificateForGateway(certificate, webHost) {
    validateSelfSignedCertificate(certificate);
    if (tls.checkServerIdentity(webHost, certificate.toLegacyObject())) {
        throw new Error('The gateway HTTPS certificate does not match the selected certificate hostname.');
    }
    return certificate.toString();
}

function certificateForEnrolledGateway(certificate, reportedFingerprint) {
    if (typeof reportedFingerprint !== 'string' || !fingerprintPattern.test(reportedFingerprint) ||
        certificate.fingerprint256 !== reportedFingerprint.toUpperCase()) {
        throw new Error('The certificate presented through the tunnel does not match the gateway-reported fingerprint.');
    }
    validateSelfSignedCertificate(certificate);
    return certificate.toString();
}

module.exports = { probeGatewayCertificate, certificateForGateway, certificateForEnrolledGateway };
