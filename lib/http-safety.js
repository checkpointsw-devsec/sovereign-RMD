'use strict';

const { STATUS_CODES } = require('node:http');
const { TextDecoder } = require('node:util');

const MAX_BODY_BYTES = 4096;

class HttpError extends Error {
  constructor(status, message) {
    super(message || STATUS_CODES[status] || 'Request failed');
    this.name = 'HttpError';
    this.status = status;
    this.statusCode = status;
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let chunks = [];
    let settled = false;

    function cleanup() {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onError);
      req.removeListener('close', onClose);
    }

    function fail(status) {
      if (!settled) {
        settled = true;
        chunks = [];
        reject(new HttpError(status));
      }
    }

    function onData(chunk) {
      if (settled) return;
      if (!Buffer.isBuffer(chunk) && !(chunk instanceof Uint8Array)) {
        fail(400);
        return;
      }
      size += chunk.byteLength;
      if (size > MAX_BODY_BYTES) {
        fail(413);
        return;
      }
      chunks.push(chunk);
    }

    function onEnd() {
      if (!settled) {
        try {
          const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks, size));
          settled = true;
          resolve(text);
        } catch {
          fail(400);
        }
      }
      cleanup();
    }

    function onAborted() {
      fail(400);
    }

    function onError() {
      fail(400);
    }

    function onClose() {
      fail(400);
      cleanup();
    }

    if (req.aborted || req.destroyed || req.readableEnded) {
      fail(400);
      return;
    }
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('aborted', onAborted);
    req.on('error', onError);
    req.on('close', onClose);
  });
}

const safeOperations = new Set([
  'request', 'server', 'startup', 'shutdown', 'enrollment', 'gateway',
  'portal_asset', 'websocket_upgrade', 'gateway_https_proxy', 'gateway_identity_write', 'terminal_ssh',
  'tunnel_monitor', 'alerts',
]);
const safeCodes = new Set([
  'EACCES', 'EADDRINUSE', 'ECONNREFUSED', 'ECONNRESET', 'EHOSTUNREACH',
  'ENOENT', 'ENOSPC', 'ETIMEDOUT', 'CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT',
  'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
]);

function logError(operation, error, gatewayId) {
  // Neither arbitrary operation names nor error properties are trusted log data.
  const record = {
    timestamp: new Date().toISOString(),
    level: 'error',
    operation: safeOperations.has(operation) ? operation : 'unknown',
    category: 'unexpected',
  };
  if (safeCodes.has(error?.code)) record.code = error.code;
  if (typeof gatewayId === 'string' && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(gatewayId)) {
    record.gatewayId = gatewayId;
  }
  process.stderr.write(`${JSON.stringify(record)}\n`);
}

function requestFailure(error, req, res) {
  if (!(error instanceof HttpError) ||
      !Number.isInteger(error.status) || error.status < 400 || error.status > 499) {
    logError('request', error);
    if (res.headersSent) {
      res.destroy();
      return;
    }
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Internal Server Error');
    return;
  }

  if (res.headersSent) {
    res.destroy();
    return;
  }
  const message = STATUS_CODES[error.status] || 'Request failed';
  res.writeHead(error.status, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(message);
}

const serverOptions = {
  requestTimeout: 30000,
  headersTimeout: 10000,
  keepAliveTimeout: 5000,
};

module.exports = { readBody, HttpError, requestFailure, serverOptions, logError };
