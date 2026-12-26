'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { LruCache } = require('../lib/cache');

test('LruCache stores and retrieves case-insensitively', () => {
    const cache = new LruCache({ maxEntries: 3, ttlMs: 5000 });
    cache.set('domain:Google.COM', { ok: true });

    const hit = cache.get('DOMAIN:google.com');
    assert.ok(hit);
    assert.deepEqual(hit.value, { ok: true });
    assert.equal(cache.size, 1);
});

test('LruCache evicts least-recently-used item when full', () => {
    const cache = new LruCache({ maxEntries: 2, ttlMs: 5000 });
    cache.set('a', 1);
    cache.set('b', 2);

    // Touch 'a' so 'b' becomes least-recently-used
    assert.equal(cache.get('a').value, 1);

    cache.set('c', 3);
    assert.equal(cache.get('b'), null);
    assert.equal(cache.get('a').value, 1);
    assert.equal(cache.get('c').value, 3);
});

test('LruCache expires entries after TTL', async () => {
    const cache = new LruCache({ maxEntries: 5, ttlMs: 25 });
    cache.set('short', 'val');
    assert.equal(cache.get('short').value, 'val');

    await new Promise(r => setTimeout(r, 40));
    assert.equal(cache.get('short'), null);
    assert.equal(cache.size, 0);
});
