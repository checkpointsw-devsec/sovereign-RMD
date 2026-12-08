'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { test } = require('node:test');
const httpProxy = require('http-proxy');
const { PortalAuth } = require('../lib/portal-auth');
const { openDatabase } = require('../lib/portal-database');

async function listen(server) {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return server.address().port;
}

async function waitForPortal(port, publicHost, child) {
    for (let attempt = 0; attempt < 100 && child.exitCode === null; attempt++) {
        const status = await new Promise(resolve => {
            const request = http.get({ host: '127.0.0.1', port, path: '/',
                headers: { Host: publicHost, 'X-Forwarded-Proto': 'https' } }, response => {
                response.resume();
                resolve(response.statusCode);
            });
            request.once('error', () => resolve());
        });
        if (status === 200) return;
        await delay(50);
    }
    throw new Error('The test portal did not start.');
}

test('remote gateway cookies stay isolated and the SSH form waits for JavaScript in Chromium', {
    skip: process.env.GATEWAY_BROWSER_TESTS !== 'true', timeout: 30000
}, async t => {
    const { chromium } = require('playwright');
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-cookie-browser-'));
    const certFile = require.resolve('ssh2/test/fixtures/https_cert.pem');
    const tls = { cert: fs.readFileSync(certFile), key: fs.readFileSync(require.resolve('ssh2/test/fixtures/https_key.pem')) };
    const servers = [];
    let child;
    let browser;
    let childErrors = '';
    t.after(async () => {
        await browser?.close();
        if (child?.exitCode === null) {
            const exited = once(child, 'exit');
            child.kill();
            await exited;
        }
        await Promise.all(servers.map(server => new Promise(resolve => {
            server.close(resolve);
            server.closeAllConnections();
        })));
        fs.rmSync(directory, { force: true, recursive: true });
    });
    const password = 'browser-integration-test-password';
    const database = openDatabase(directory);
    const auth = new PortalAuth(database.db, directory);
    assert.equal((await auth.setup(auth.setupToken, password, password)).status, 201);
    database.db.close();

    const gatewayRecords = [];
    for (const [index, name] of ['one', 'two'].entries()) {
        const csrf = 'csrf-' + name;
        const upstream = https.createServer(tls, (req, res) => {
            if (req.url === '/csrf') {
                const cookies = req.headers.cookie?.split(/;\s*/) || [];
                const trusted = req.method === 'POST' && req.headers.origin === 'https://localhost:443' &&
                    cookies.includes('XSRF-TOKEN=' + csrf) && cookies.includes('uiHint=' + name) &&
                    req.headers['x-xsrf-token'] === csrf && !cookies.some(value => value.startsWith('__Host-'));
                return res.writeHead(trusted ? 200 : 403).end();
            }
            res.writeHead(200, { 'Content-Type': 'text/html', 'Set-Cookie': [
                'XSRF-TOKEN=' + csrf + '; Domain=localhost; Path=/; Secure',
                'private_session=session-' + name + '; Path=/; Secure; HttpOnly'
            ] }).end('<!doctype html><title>Gateway ' + name + '</title><h1>Gateway ' + name + '</h1>');
        });
        servers.push(upstream);
        gatewayRecords.push({
            id: 'gateway-' + name, name, webHost: 'localhost', webPort: 443,
            browserPort: 20000 + 3 * index, webTunnelPort: await listen(upstream), sshTunnelPort: 20002 + 3 * index,
            sshFingerprint: 'SHA256:' + String(index).repeat(43), webCaFile: certFile
        });
    }
    const registry = path.join(directory, 'gateways.json');
    fs.writeFileSync(registry, JSON.stringify(gatewayRecords));

    const probe = http.createServer();
    const port = await listen(probe);
    await new Promise(resolve => probe.close(resolve));
    const proxy = httpProxy.createProxyServer({ target: 'http://127.0.0.1:' + port });
    const front = https.createServer(tls, (req, res) => {
        req.headers['x-forwarded-proto'] = 'https';
        proxy.web(req, res);
    });
    servers.push(front);
    const publicHost = 'portal.example.test:' + await listen(front);
    child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
        env: { ...process.env, GATEWAY_DATA_DIR: directory, GATEWAY_ENROLLMENT_DISABLED: 'true',
            PORTAL_PORT: String(port), GATEWAYS_FILE: registry, GATEWAY_ADDRESS_PORT: '', GATEWAY_API_PORT: '',
            PORTAL_PUBLIC_ORIGIN: 'https://' + publicHost, PORTAL_REQUIRE_MFA: 'false', GATEWAY_REGISTRATION_TOKEN: '',
            GATEWAY_PUBLIC_DOMAIN: 'github.io', GATEWAY_PUBLIC_HOSTS_FILE: '' },
        stdio: ['ignore', 'ignore', 'pipe']
    });
    child.stderr.on('data', chunk => { childErrors += chunk; });
    try {
        await waitForPortal(port, publicHost, child);
    } catch (error) {
        throw new Error(error.message + ' ' + childErrors);
    }

    browser = await chromium.launch({ args: [
        '--no-proxy-server', '--host-resolver-rules=MAP portal.example.test 127.0.0.1, MAP *.github.io 127.0.0.1'
    ] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const portal = await context.newPage();
    await portal.goto('https://' + publicHost);
    await portal.locator('input[name="username"]').fill('admin');
    await portal.locator('input[name="password"]').fill(password);
    await portal.getByRole('button', { name: 'Sign in' }).click();

    async function openGateway(name) {
        const opened = portal.waitForEvent('popup');
        await portal.locator('form[action="/web?id=gateway-' + name + '"] button').click();
        const page = await opened;
        await page.waitForLoadState('domcontentloaded');
        assert.equal(await page.title(), 'Gateway ' + name);
        return page;
    }
    const one = await openGateway('one');
    const two = await openGateway('two');
    assert.notEqual(new URL(one.url()).hostname, new URL(two.url()).hostname);
    assert.equal(await one.evaluate(() => document.cookie), 'XSRF-TOKEN=csrf-one');
    assert.equal(await two.evaluate(() => document.cookie), 'XSRF-TOKEN=csrf-two');
    await one.evaluate(() => {
        document.cookie = 'uiHint=one; Path=/; Secure';
        document.cookie = 'XSRF-TOKEN=foreign; Domain=github.io; Path=/; Secure';
    });
    assert.equal(await two.evaluate(() => document.cookie), 'XSRF-TOKEN=csrf-two');
    await two.evaluate(() => { document.cookie = 'uiHint=two; Path=/; Secure'; });
    for (const [page, name] of [[one, 'one'], [two, 'two']]) {
        const result = await page.evaluate(async () => {
            const cookies = document.cookie.split('; ');
            const csrf = cookies.find(value => value.startsWith('XSRF-TOKEN=')).split('=')[1];
            const response = await fetch('/csrf', { method: 'POST', headers: { 'X-XSRF-Token': csrf } });
            return { status: response.status, cookies: cookies.sort() };
        });
        assert.deepEqual(result, { status: 200, cookies: ['XSRF-TOKEN=csrf-' + name, 'uiHint=' + name] });
    }

    const sshUrl = 'https://' + publicHost + '/ssh?id=gateway-one';
    const terminal = await context.newPage();
    assert.equal((await terminal.goto(sshUrl)).status(), 200);
    await terminal.locator('#ssh-connect:enabled').waitFor();

    const noScripts = await browser.newContext({
        ignoreHTTPSErrors: true, javaScriptEnabled: false, storageState: await context.storageState()
    });
    const fallback = await noScripts.newPage();
    assert.equal((await fallback.goto(sshUrl)).status(), 200);
    assert.equal(await fallback.locator('#ssh').getAttribute('method'), 'post');
    assert.equal(await fallback.locator('#ssh-connect').isDisabled(), true);
    await noScripts.close();
});
