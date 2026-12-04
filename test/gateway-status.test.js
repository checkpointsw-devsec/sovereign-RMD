'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { openDatabase } = require('../lib/portal-database');
const { GatewayStatus, listeningPorts } = require('../lib/gateway-status');

test('tunnel observations raise one down alert after the delay and one recovery alert', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-status-test-'));
    const store = openDatabase(directory);
    t.after(() => {
        store.db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });
    const status = new GatewayStatus(store.db);
    const minute = 60000;
    assert.equal(status.observe('gw1', true, 10 * minute, 0), undefined);
    assert.equal(status.observe('gw1', false, 10 * minute, minute), undefined);
    assert.equal(status.observe('gw1', false, 10 * minute, 10 * minute), undefined);
    assert.deepEqual(status.observe('gw1', false, 10 * minute, 11 * minute), { event: 'down', since: minute });
    assert.equal(status.observe('gw1', false, 10 * minute, 20 * minute), undefined, 'a down alert is raised once');
    assert.deepEqual(status.observe('gw1', true, 10 * minute, 21 * minute), { event: 'up', since: minute });
    // A short outage below the delay raises nothing, also not on recovery.
    assert.equal(status.observe('gw1', false, 10 * minute, 22 * minute), undefined);
    assert.equal(status.observe('gw1', true, 10 * minute, 23 * minute), undefined);
    // 0 turns tunnel alerts off.
    assert.equal(status.observe('gw2', false, 0, 0), undefined);
    assert.equal(status.observe('gw2', false, 0, 100 * minute), undefined);
    status.lease('gw1', 5);
    status.enrollment('gw1', 'gateway_rekeyed');
    status.flush();
    // State survives a restart, so an outage that began before it keeps its start time.
    const reloaded = new GatewayStatus(store.db);
    assert.equal(reloaded.get('gw1').tunnel_up, 1);
    assert.equal(reloaded.get('gw1').tunnel_since, 23 * minute);
    assert.equal(reloaded.get('gw1').last_lease_at, 5);
    assert.equal(reloaded.get('gw1').enrollment_event, 'gateway_rekeyed');
    assert.equal(reloaded.get('gw2').tunnel_since, 0);
});

test('listening ports are read from /proc/net without connecting', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-status-proc-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'tcp');
    fs.writeFileSync(file, [
        '  sl  local_address rem_address   st tx_queue rx_queue',
        '   0: 0100007F:4E20 00000000:0000 0A 00000000:00000000',
        '   1: 0100007F:4E21 0100007F:9C40 01 00000000:00000000'
    ].join('\n'));
    assert.deepEqual([...listeningPorts([file])], [20000]);
    assert.equal(listeningPorts([path.join(directory, 'missing')]), undefined);
});
