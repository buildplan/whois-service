'use strict';

/**
 * Bounded in-memory LRU cache with TTL expiration.
 * Designed to stay strictly within small container memory limits (e.g. 128MB).
 */
class LruCache {
    constructor({ maxEntries = 500, ttlMs = 60 * 60 * 1000 } = {}) {
        this.maxEntries = maxEntries;
        this.ttlMs = ttlMs;
        this.map = new Map();
    }

    normalizeKey(key) {
        return String(key || '').trim().toLowerCase();
    }

    get(key) {
        const k = this.normalizeKey(key);
        if (!k || !this.map.has(k)) return null;

        const entry = this.map.get(k);
        if (Date.now() >= entry.expiresAt) {
            this.map.delete(k);
            return null;
        }

        // Promote to most-recently-used position
        this.map.delete(k);
        this.map.set(k, entry);

        return {
            value: entry.value,
            cachedAt: entry.cachedAt,
            expiresAt: entry.expiresAt
        };
    }

    set(key, value, customTtlMs) {
        const k = this.normalizeKey(key);
        if (!k) return;

        if (this.map.has(k)) {
            this.map.delete(k);
        } else if (this.map.size >= this.maxEntries) {
            this.pruneExpired();
            if (this.map.size >= this.maxEntries) {
                const oldestKey = this.map.keys().next().value;
                if (oldestKey !== undefined) {
                    this.map.delete(oldestKey);
                }
            }
        }

        const now = Date.now();
        const ttl = typeof customTtlMs === 'number' ? customTtlMs : this.ttlMs;
        this.map.set(k, {
            value,
            cachedAt: now,
            expiresAt: now + ttl
        });
    }

    delete(key) {
        return this.map.delete(this.normalizeKey(key));
    }

    clear() {
        this.map.clear();
    }

    pruneExpired() {
        const now = Date.now();
        for (const [k, entry] of this.map.entries()) {
            if (now >= entry.expiresAt) {
                this.map.delete(k);
            }
        }
    }

    get size() {
        this.pruneExpired();
        return this.map.size;
    }
}

module.exports = { LruCache };
