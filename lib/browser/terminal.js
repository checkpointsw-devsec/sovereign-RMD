'use strict';

const form = document.querySelector('#ssh');
const connect = document.querySelector('#ssh-connect');
const status = document.querySelector('#status');
const screen = document.querySelector('#terminal');
const help = document.querySelector('#ssh-help');
document.querySelector('#ssh-help-open').addEventListener('click', () => help.showModal());
document.querySelector('#ssh-help-close').addEventListener('click', () => help.close());
// A click on the backdrop (outside the dialog box) closes it too.
help.addEventListener('click', event => { if (event.target === help) help.close(); });
const terminal = new Terminal({ convertEol: false, theme: { background: '#0f1724' } });
const fit = new FitAddon.FitAddon();
terminal.loadAddon(fit);
terminal.open(screen);
let socket;
let ready = false;

function send(message) {
    if (ready && socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify(message));
}

function resize() {
    const dimensions = fit.proposeDimensions();
    if (!dimensions || !Number.isFinite(dimensions.cols) || !Number.isFinite(dimensions.rows)) return;
    terminal.resize(Math.min(500, dimensions.cols), Math.max(2, Math.min(300, dimensions.rows)));
}

resize();
new ResizeObserver(resize).observe(screen);
terminal.onResize(size => send(size));
terminal.onData(input => send({ input }));

form.addEventListener('submit', event => {
    event.preventDefault();
    connect.disabled = true;
    const url = new URL('/terminal', location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    url.search = location.search;
    const username = form.elements.username.value;
    status.textContent = 'Connecting…';
    socket = new WebSocket(url);
    socket.binaryType = 'arraybuffer';
    socket.onopen = () => {
        socket.send(JSON.stringify({
            username,
            password: form.elements.password.value,
            cols: terminal.cols,
            rows: terminal.rows
        }));
        form.elements.password.value = '';
    };
    socket.onmessage = event => {
        if (typeof event.data === 'string') {
            ready = true;
            status.textContent = 'Connected';
            send({ cols: terminal.cols, rows: terminal.rows });
            terminal.focus();
        } else terminal.write(new Uint8Array(event.data));
    };
    socket.onclose = event => {
        ready = false;
        form.elements.password.value = '';
        status.textContent = event.reason || 'Disconnected';
        connect.disabled = false;
    };
});
connect.disabled = false;
