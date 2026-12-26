'use strict';

const net = require('net');

const BOOTSTRAP_URLS = {
    dns: 'https://data.iana.org/rdap/dns.json',
    ipv4: 'https://data.iana.org/rdap/ipv4.json',
    ipv6: 'https://data.iana.org/rdap/ipv6.json',
    asn: 'https://data.iana.org/rdap/asn.json'
};

const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000; // 24 Hours

const store = {
    dns: { loadedAt: 0, map: null, inflight: null },
    ipv4: { loadedAt: 0, list: null, inflight: null },
    ipv6: { loadedAt: 0, list: null, inflight: null },
    asn: { loadedAt: 0, list: null, inflight: null }
};

function pickHttpsBase(urls) {
    if (!Array.isArray(urls)) return null;
    const httpsUrl = urls.find(u => typeof u === 'string' && u.startsWith('https://'));
    const chosen = httpsUrl || urls.find(u => typeof u === 'string' && u.startsWith('http://'));
    if (!chosen) return null;
    return chosen.endsWith('/') ? chosen : `${chosen}/`;
}

function ipv4ToUint32(ip) {
    const p = ip.split('.').map(Number);
    return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function ipv6ToBigInt(ip) {
    const lower = ip.toLowerCase();
    const v4Mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4Mapped && net.isIPv4(v4Mapped[1])) {
        return (0xffffn << 32n) | BigInt(ipv4ToUint32(v4Mapped[1]));
    }
    const [left, right] = lower.split('::');
    const l = left ? left.split(':').filter(Boolean) : [];
    const r = right !== undefined ? (right ? right.split(':').filter(Boolean) : []) : [];
    const fill = right !== undefined ? Math.max(0, 8 - (l.length + r.length)) : 0;
    const parts = [...l, ...Array(fill).fill('0'), ...r];
    let val = 0n;
    for (let i = 0; i < 8; i++) {
        val = (val << 16n) | BigInt(parseInt(parts[i] || '0', 16));
    }
    return val;
}

async function loadBootstrap(kind) {
    const slot = store[kind];
    const now = Date.now();
    if ((slot.map || slot.list) && (now - slot.loadedAt < BOOTSTRAP_TTL_MS)) {
        return slot;
    }
    if (slot.inflight) return slot.inflight;

    slot.inflight = (async () => {
        try {
            const res = await fetch(BOOTSTRAP_URLS[kind], {
                headers: { 'Accept': 'application/json', 'User-Agent': 'WiredAlter-WHOIS/1.2' },
                signal: AbortSignal.timeout(5000)
            });
            if (!res.ok) throw new Error(`IANA bootstrap HTTP ${res.status}`);
            const json = await res.json();
            const services = Array.isArray(json.services) ? json.services : [];

            if (kind === 'dns') {
                const map = new Map();
                for (const [tlds, urls] of services) {
                    const base = pickHttpsBase(urls);
                    if (!base || !Array.isArray(tlds)) continue;
                    for (const tld of tlds) {
                        map.set(String(tld).toLowerCase(), base);
                    }
                }
                slot.map = map;
            } else if (kind === 'ipv4') {
                const list = [];
                for (const [cidrs, urls] of services) {
                    const base = pickHttpsBase(urls);
                    if (!base || !Array.isArray(cidrs)) continue;
                    for (const cidr of cidrs) {
                        const [ip, lenStr] = String(cidr).split('/');
                        const prefix = Number(lenStr);
                        if (!net.isIPv4(ip) || Number.isNaN(prefix)) continue;
                        const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
                        list.push({ net: (ipv4ToUint32(ip) & mask) >>> 0, mask, prefix, base });
                    }
                }
                list.sort((a, b) => b.prefix - a.prefix);
                slot.list = list;
            } else if (kind === 'ipv6') {
                const list = [];
                for (const [cidrs, urls] of services) {
                    const base = pickHttpsBase(urls);
                    if (!base || !Array.isArray(cidrs)) continue;
                    for (const cidr of cidrs) {
                        const [ip, lenStr] = String(cidr).split('/');
                        const prefix = Number(lenStr);
                        if (!net.isIPv6(ip) || Number.isNaN(prefix)) continue;
                        const shift = BigInt(128 - prefix);
                        const netVal = prefix === 0 ? 0n : (ipv6ToBigInt(ip) >> shift) << shift;
                        list.push({ netVal, shift, prefix, base });
                    }
                }
                list.sort((a, b) => b.prefix - a.prefix);
                slot.list = list;
            } else if (kind === 'asn') {
                const list = [];
                for (const [ranges, urls] of services) {
                    const base = pickHttpsBase(urls);
                    if (!base || !Array.isArray(ranges)) continue;
                    for (const range of ranges) {
                        const parts = String(range).split('-').map(Number);
                        const min = parts[0];
                        const max = parts.length > 1 ? parts[1] : parts[0];
                        if (!Number.isNaN(min) && !Number.isNaN(max)) {
                            list.push({ min, max, base });
                        }
                    }
                }
                slot.list = list;
            }

            slot.loadedAt = Date.now();
            return slot;
        } finally {
            slot.inflight = null;
        }
    })();

    return slot.inflight;
}

/**
 * Resolve direct authoritative RDAP endpoint URL using official IANA RDAP Bootstrap.
 * Returns:
 *  - `{ url, authoritative: true }` when found in IANA RDAP bootstrap
 *  - `{ url: null, unsupported: true }` when bootstrap loaded cleanly and confirms no RDAP service exists
 *  - `{ url: 'https://rdap.org/...', authoritative: false }` only if IANA bootstrap could not be loaded
 */
async function resolveRdapUrl(type, query) {
    if (type === 'domain') {
        const labels = query.toLowerCase().split('.');
        try {
            const slot = await loadBootstrap('dns');
            if (slot.map) {
                // Check multi-label TLD first if present, then top-level label
                for (let i = 1; i < labels.length; i++) {
                    const suffix = labels.slice(i).join('.');
                    if (slot.map.has(suffix)) {
                        return { url: `${slot.map.get(suffix)}domain/${encodeURIComponent(query)}`, authoritative: true };
                    }
                }
                return { url: null, unsupported: true };
            }
        } catch {
            // Fallback to rdap.org if data.iana.org is unreachable
        }
        return { url: `https://rdap.org/domain/${encodeURIComponent(query)}`, authoritative: false };
    }

    if (type === 'ip') {
        const ver = net.isIP(query);
        try {
            if (ver === 4) {
                const slot = await loadBootstrap('ipv4');
                if (slot.list) {
                    const target = ipv4ToUint32(query);
                    const hit = slot.list.find(item => ((target & item.mask) >>> 0) === item.net);
                    if (hit) return { url: `${hit.base}ip/${encodeURIComponent(query)}`, authoritative: true };
                    return { url: null, unsupported: true };
                }
            } else if (ver === 6) {
                const slot = await loadBootstrap('ipv6');
                if (slot.list) {
                    const target = ipv6ToBigInt(query);
                    const hit = slot.list.find(item => item.prefix === 0 || ((target >> item.shift) << item.shift) === item.netVal);
                    if (hit) return { url: `${hit.base}ip/${encodeURIComponent(query)}`, authoritative: true };
                    return { url: null, unsupported: true };
                }
            }
        } catch { /* fallback below */ }
        return { url: `https://rdap.org/ip/${encodeURIComponent(query)}`, authoritative: false };
    }

    if (type === 'asn') {
        const num = Number(String(query).replace(/^AS/i, ''));
        try {
            const slot = await loadBootstrap('asn');
            if (slot.list) {
                const hit = slot.list.find(item => num >= item.min && num <= item.max);
                if (hit) return { url: `${hit.base}autnum/${encodeURIComponent(String(num))}`, authoritative: true };
                return { url: null, unsupported: true };
            }
        } catch { /* fallback below */ }
        return { url: `https://rdap.org/autnum/${encodeURIComponent(String(num))}`, authoritative: false };
    }

    return { url: null, unsupported: true };
}

module.exports = { resolveRdapUrl };
