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

module.exports = { normalizeAccessTags, readAccessTags };
