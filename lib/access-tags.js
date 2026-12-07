'use strict';

const { HttpError } = require('./http-safety');

function normalizeAccessTags(value = []) {
    if (!Array.isArray(value) || value.some(tag =>
        typeof tag !== 'string' || !tag.trim() || /[,\p{Cc}\p{Cs}]/u.test(tag))) {
        throw new HttpError(400, 'Access tags must be an array of non-empty text strings without commas or control characters.');
    }
    return [...new Set(value.map(tag => tag.trim()))];
}

function readAccessTags(encoded) {
    return JSON.parse(encoded ?? '[]');
}

function changeAccessTags(current, changes, add) {
    const tags = new Set(normalizeAccessTags(changes));
    return add ? [...new Set([...current, ...tags])] : current.filter(tag => !tags.has(tag));
}

module.exports = { normalizeAccessTags, readAccessTags, changeAccessTags };
