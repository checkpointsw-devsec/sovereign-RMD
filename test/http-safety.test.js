'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { PassThrough } = require('node:stream');
const { once } = require('node:events');
const { test } = require('node:test');
const { readBody, HttpError, requestFailure, serverOptions, logError } = require('../lib/http-safety');

async function readChunks(chunks) {
  const stream = new PassThrough();
  const result = readBody(stream);
  for (const chunk of chunks) stream.write(chunk);
  stream.end();
  return result;
}

function isHttpError(status) {
  return (error) => error instanceof HttpError && error.status === status;
}

test('readBody limits UTF-8 bytes, not characters, and preserves split characters', async () => {
  const atLimit = Buffer.from('é'.repeat(2048));
  assert.equal(await readChunks([atLimit.subarray(0, 1), atLimit.subarray(1)]), 'é'.repeat(2048));
  assert.equal(await readChunks([Buffer.from('\ufeffhello')]), '\ufeffhello');
  await assert.rejects(readChunks([atLimit, Buffer.from('x')]), isHttpError(413));
  await assert.rejects(readChunks([Buffer.from([0xc3, 0x28])]), isHttpError(400));
});

test('readBody rejects aborted, unreadable and prematurely closed streams', async () => {
  for (const event of ['aborted', 'error', 'close']) {
    const stream = new PassThrough();
    const body = readBody(stream);
    if (event === 'error') stream.emit(event, new Error('private body'));
    else stream.emit(event);
    await assert.rejects(body, isHttpError(400));
    if (event !== 'close') stream.destroy();
  }
});

test('requestFailure sends fixed safe responses and destroys responses with sent headers', () => {
  const calls = [];
  const res = {
    headersSent: false,
    writeHead: (status, headers) => calls.push({ status, headers }),
    end: (body) => calls.push(body),
    destroy: () => calls.push('destroy'),
  };
  requestFailure(new HttpError(400, 'secret'), {}, res);
  assert.equal(calls[0].status, 400);
  assert.match(calls[0].headers['Content-Type'], /^text\/plain/);
  assert.equal(calls[1], 'Bad Request');
  calls.length = 0;
  res.headersSent = true;
  requestFailure(new HttpError(413), {}, res);
  assert.deepEqual(calls, ['destroy']);
});

test('unexpected errors and operation names cannot leak secrets to logs or responses', () => {
  const writes = [];
  const original = process.stderr.write;
  process.stderr.write = (data) => { writes.push(String(data)); return true; };
  try {
    const calls = [];
    const res = {
      headersSent: false,
      writeHead: (status, headers) => calls.push({ status, headers }),
      end: (body) => calls.push(body),
      destroy: () => calls.push('destroy'),
    };
    const error = Object.assign(new Error('secret message /private?token=secret'), { code: 'SECRET_TOKEN' });
    requestFailure(error, { url: '/private?token=secret', headers: { authorization: 'secret' } }, res);
    assert.equal(calls[0].status, 500);
    assert.equal(calls[1], 'Internal Server Error');
    res.headersSent = true;
    requestFailure(error, {}, res);
    assert.equal(calls.at(-1), 'destroy');
    logError('secret operation', error);
    for (const line of writes) {
      assert.doesNotMatch(line, /secret|private|token/i);
      const record = JSON.parse(line);
      assert.equal(record.level, 'error');
      assert.equal(record.category, 'unexpected');
      assert.ok(!Number.isNaN(Date.parse(record.timestamp)));
    }
    assert.equal(JSON.parse(writes.at(-1)).operation, 'unknown');
  } finally {
    process.stderr.write = original;
  }
});

test('oversized streaming requests receive 413 promptly and are drained for the next request', { timeout: 5000 }, async (t) => {
  const server = http.createServer(serverOptions, async (req, res) => {
    try {
      const body = await readBody(req);
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
    } catch (error) {
      requestFailure(error, req, res);
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const socket = net.createConnection(server.address().port, '127.0.0.1');
  t.after(() => { socket.destroy(); server.close(); });
  await once(socket, 'connect');
  socket.setEncoding('utf8');
  let received = '';
  socket.on('data', (data) => { received += data; });
  socket.write('POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4500\r\n\r\n' + 'a'.repeat(4100));
  while (!received.includes('413 Payload Too Large')) await once(socket, 'data');
  socket.write('a'.repeat(400) + 'POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
  await once(socket, 'end');
  assert.match(received, /HTTP\/1\.1 413 Payload Too Large/);
  assert.match(received, /HTTP\/1\.1 200 OK/);
  assert.ok(received.endsWith('ok'));
});
