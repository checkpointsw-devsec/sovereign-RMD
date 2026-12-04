'use strict';

const secret = document.querySelector('#enrollment-secret');
const generate = document.querySelector('#generate-enrollment-secret');
const copy = document.querySelector('#copy-enrollment-secret');
const status = document.querySelector('#enrollment-secret-status');

secret.addEventListener('input', () => {
    copy.disabled = !secret.validity.valid;
    status.textContent = '';
});

generate.addEventListener('click', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    secret.type = 'password';
    secret.value = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
    copy.disabled = false;
    status.textContent = 'Secret generated.';
});

copy.addEventListener('click', async () => {
    if (!secret.validity.valid) return;
    try {
        await window.navigator.clipboard.writeText(secret.value);
        secret.type = 'password';
        status.textContent = 'Secret copied.';
    } catch {
        secret.type = 'text';
        secret.focus();
        secret.select();
        status.textContent = 'Clipboard access is unavailable. Press Ctrl+C to copy the selected secret.';
    }
});
