'use strict';

const express = require('express');
const cors = require('cors');
const path = require('path');
const { rateLimit } = require('express-rate-limit');
require('dns').setDefaultResultOrder('ipv4first');

const { LruCache } = require('./lib/cache');
const { parseInput } = require('./lib/validate');
const { lookupRdap } = require('./lib/rdap');
const { lookupLinux, lookupDeep, lookupNpm, parseLegacyWhois, isNotFoundOutput, debugLog } = require('./lib/whois');
const { getDomainDns, getReverseDns } = require('./lib/dns');

const app = express();

// --- CONFIGURATION ---
app.set('json spaces', 2);
app.set('trust proxy', 1);
app.disable('x-powered-by');

// Bounded LRU Cache: max 500 entries, 1 hour TTL (safe for 128MB container limit)
const cache = new LruCache({ maxEntries: 500, ttlMs: 60 * 60 * 1000 });

app.use(express.static(path.join(__dirname, 'views'), { index: false }));

const STATIC_ASSET_RE = /\.(?:css|js|mjs|map|png|jpg|jpeg|gif|webp|svg|ico|webmanifest|woff2?|ttf|eot|txt|xml)$/i;

// --- HELPERS ---
function isCli(userAgent) {
    const ua = (userAgent || '').toLowerCase();
    return ua.includes('curl') || ua.includes('wget') || ua.includes('httpie') ||
        ua.includes('python') || ua.includes('powershell') || ua.includes('aiohttp') ||
        ua.includes('go-http-client') || ua.includes('xh') || ua.includes('fetch/');
}

async function getIpIntelligence(ip) {
    try {
        const res = await fetch(`https://ip.wiredalter.com/api/info?ip=${encodeURIComponent(ip)}`, {
            headers: { 'Accept': 'application/json', 'User-Agent': 'WiredAlter-WHOIS/1.2' },
            signal: AbortSignal.timeout(5000)
        });
        if (!res.ok) return null;
        return await res.json();
    } catch {
        return null;
    }
}

function buildReservedResult(parsedInput) {
    const info = parsedInput.reservedInfo;
    const rawLines = [
        `Resource: ${parsedInput.normalized}`,
        `Classification: ${info.category}`,
        `Specification: ${info.rfc}`,
        `Summary: ${info.summary}`,
        ``,
        `>>> Special-Purpose / Non-Public Registry Resource (${info.rfc}) <<<`
    ];

    const structured = {
        registrar: null,
        dates: null,
        dnssec: null,
        statuses: [{
            code: 'reserved',
            label: info.category,
            category: 'info',
            description: `${info.summary} (${info.rfc})`
        }],
        contacts: null,
        nameservers: [],
        network: parsedInput.type === 'ip' ? {
            handle: info.rfc,
            name: info.category.toUpperCase().replace(/\s+/g, '-'),
            cidr: null,
            cidrs: [],
            start_address: null,
            end_address: null,
            ip_version: `v${parsedInput.ipVersion}`,
            type: 'IANA Special-Purpose',
            country: null,
            parent_handle: null,
            rir: 'IANA',
            org: 'IANA Special-Purpose Address Registry',
            abuse_email: null,
            abuse_phone: null,
            created: null,
            updated: null,
            statuses: [],
            source_server: info.rfc
        } : null,
        asn: parsedInput.type === 'asn' ? {
            number: parsedInput.normalized,
            handle: parsedInput.normalized,
            name: info.category.toUpperCase().replace(/\s+/g, '-'),
            org: 'IANA Special-Purpose ASN Registry',
            country: null,
            rir: 'IANA',
            range: parsedInput.normalized,
            type: 'Reserved',
            abuse_email: null,
            abuse_phone: null,
            created: null,
            updated: null,
            statuses: [],
            source_server: info.rfc
        } : null
    };

    return {
        rawData: rawLines.join('\n'),
        methodUsed: 'IANA Special-Purpose Registry',
        source: info.rfc,
        availability: 'reserved',
        rdapRaw: null,
        structured,
        cached: false,
        cachedAt: null
    };
}

// --- TIERED RDAP + WHOIS CONTROLLER ---
async function resolveRegistration(parsedInput) {
    if (parsedInput.isReserved) {
        return buildReservedResult(parsedInput);
    }

    const cacheKey = `${parsedInput.type}:${parsedInput.lookupQuery}`;
    const cachedHit = cache.get(cacheKey);
    if (cachedHit) {
        debugLog(`Cache hit for ${cacheKey}`);
        return {
            ...cachedHit.value,
            cached: true,
            cachedAt: new Date(cachedHit.cachedAt).toISOString()
        };
    }

    const { type, lookupQuery } = parsedInput;

    // UK Public Sector (.gov.uk / .ac.uk) is managed by Jisc (whois.ja.net), which does not run RDAP
    const isUkPublicSector = type === 'domain' && (lookupQuery.endsWith('.gov.uk') || lookupQuery.endsWith('.ac.uk'));

    let rawData = null;
    let methodUsed = 'Failed';
    let source = null;
    let availability = 'unknown';
    let rdapRaw = null;
    let structured = null;

    // Tier 1: Modern RDAP Protocol (Domains, IPs, and ASNs)
    if (!isUkPublicSector) {
        try {
            debugLog(`Tier 1: RDAP lookup (${type})`);
            const rdapRes = await lookupRdap(type, lookupQuery);
            rawData = rdapRes.rawText;
            methodUsed = 'RDAP Protocol';
            source = rdapRes.source;
            rdapRaw = rdapRes.rdapRaw;
            structured = rdapRes.structured;
            availability = 'registered';
        } catch (errRdap) {
            if (errRdap.code === 'RDAP_NOT_FOUND' && type === 'domain') {
                // Authoritative registry RDAP confirmed domain does not exist
                const host = errRdap.serverHost || 'RDAP Registry';
                rawData = `No match for domain "${lookupQuery.toUpperCase()}".\n\n>>> Authoritative RDAP Registry (${host}) confirmed no active registration <<<\n`;
                methodUsed = 'RDAP Protocol';
                source = host;
                availability = 'available';
            } else {
                debugLog(`RDAP fallback (${errRdap.code || errRdap.message})`);
            }
        }
    }

    // Tier 2–4: Legacy WHOIS Fallbacks (if RDAP unsupported or unreachable)
    if (!rawData) {
        if (type === 'domain') {
            if (isUkPublicSector) {
                try {
                    const deep = await lookupDeep(lookupQuery);
                    rawData = deep.raw;
                    methodUsed = 'Deep Discovery (Jisc)';
                    source = deep.source;
                } catch { /* fall through */ }
            }

            if (!rawData) {
                try {
                    rawData = await lookupLinux(lookupQuery);
                    methodUsed = 'Linux Binary (Legacy)';
                    source = 'whois';
                } catch (errLinux) {
                    try {
                        const deep = await lookupDeep(lookupQuery);
                        rawData = deep.raw;
                        methodUsed = 'Deep Discovery (IANA/Manual)';
                        source = deep.source;
                    } catch {
                        try {
                            const npmRes = await lookupNpm(lookupQuery);
                            rawData = npmRes.raw;
                            methodUsed = 'NPM Library (Fallback)';
                            source = npmRes.source;
                        } catch {
                            if (errLinux && errLinux.rawOutput) {
                                rawData = errLinux.rawOutput;
                                methodUsed = 'Linux Binary (Legacy)';
                                source = 'whois';
                            }
                        }
                    }
                }
            }
        } else {
            // IP or ASN legacy fallback
            try {
                rawData = await lookupLinux(type === 'asn' ? parsedInput.normalized : lookupQuery);
                methodUsed = 'Linux Binary (Legacy)';
                source = 'whois';
            } catch {
                try {
                    const npmRes = await lookupNpm(type === 'asn' ? parsedInput.normalized : lookupQuery);
                    rawData = npmRes.raw;
                    methodUsed = 'NPM Library (Fallback)';
                    source = npmRes.source;
                } catch { /* failed */ }
            }
        }

        if (rawData) {
            if (type === 'domain' && isNotFoundOutput(rawData)) {
                availability = 'available';
            } else {
                availability = 'registered';
                structured = parseLegacyWhois(rawData, type, lookupQuery);
            }
        }
    }

    const record = {
        rawData,
        methodUsed,
        source,
        availability,
        rdapRaw,
        structured
    };

    // Cache valid responses (shorter 10m TTL for unregistered domains, 1h for registered)
    if (rawData && rawData.length > 30) {
        const ttl = availability === 'available' ? 10 * 60 * 1000 : 60 * 60 * 1000;
        cache.set(cacheKey, record, ttl);
    }

    return {
        ...record,
        cached: false,
        cachedAt: null
    };
}

async function performLookup(rawQuery, dependencies = {}) {
    const parsedInput = parseInput(rawQuery);
    if (!parsedInput.valid) {
        const err = new Error(parsedInput.error || 'Invalid format.');
        err.statusCode = 400;
        throw err;
    }

    const start = Date.now();
    const runReg = dependencies.resolveRegistration || resolveRegistration;
    const runDns = dependencies.getDomainDns || getDomainDns;
    const runPtr = dependencies.getReverseDns || getReverseDns;
    const runIpInfo = dependencies.getIpIntelligence || getIpIntelligence;

    const isPublicDomain = parsedInput.type === 'domain' && !parsedInput.isReserved;
    const isPublicIp = parsedInput.type === 'ip' && !parsedInput.isReserved;

    const [regResult, domainDns, ptrRecords, ipInfoResult] = await Promise.all([
        runReg(parsedInput),
        isPublicDomain ? runDns(parsedInput.dnsTarget, parsedInput.registrableDomain) : Promise.resolve(null),
        isPublicIp ? runPtr(parsedInput.lookupQuery) : Promise.resolve([]),
        isPublicIp ? runIpInfo(parsedInput.lookupQuery) : Promise.resolve(null)
    ]);

    const st = regResult.structured || {};
    const nameserverList = Array.isArray(st.nameservers)
        ? st.nameservers.map(n => n.host)
        : [];

    // 100% Backward-compatible `parsed` & `ips` objects for existing API / jq users
    const legacyParsed = {
        registrar: st.registrar?.name || st.network?.org || st.asn?.org || null,
        created: st.dates?.created || null,
        expires: st.dates?.expires || null,
        updated: st.dates?.updated || null,
        nameservers: nameserverList
    };

    const legacyIps = domainDns ? { v4: domainDns.v4, v6: domainDns.v6 } : null;

    const dnsPayload = parsedInput.type === 'domain'
        ? (domainDns || { target: parsedInput.dnsTarget, v4: [], v6: [], mx: [], mail_provider: null, caa: [], has_spf: false, has_dmarc: false, dmarc_policy: null })
        : (parsedInput.type === 'ip' ? { ptr: ptrRecords || [] } : null);

    return {
        query: rawQuery,
        normalized: parsedInput.normalized,
        lookup_target: parsedInput.lookupQuery,
        registrable_domain: parsedInput.registrableDomain || null,
        unicode_name: parsedInput.unicodeName || null,
        is_subdomain: Boolean(parsedInput.isSubdomain),
        is_idn: Boolean(parsedInput.isIdn),
        type: parsedInput.type,
        availability: regResult.availability,
        reserved_info: parsedInput.reservedInfo || null,
        method: regResult.methodUsed,
        source: regResult.source || null,
        cached: Boolean(regResult.cached),
        cached_at: regResult.cachedAt || null,
        timestamp: new Date().toISOString(),
        latency_ms: Date.now() - start,
        parsed: legacyParsed,
        registrar: st.registrar || null,
        dates: st.dates || null,
        dnssec: st.dnssec || null,
        statuses: st.statuses || [],
        contacts: st.contacts || null,
        nameserver_details: st.nameservers || [],
        ips: legacyIps,
        dns: dnsPayload,
        ip_info: ipInfoResult,
        network: st.network || null,
        asn: st.asn || null,
        rdap_raw: regResult.rdapRaw || null,
        raw: regResult.rawData || 'WHOIS Lookup failed or server unreachable.'
    };
}

function formatCliReport(result) {
    const lines = [];
    const divider = '------------------------------------------------------------';

    lines.push('');
    lines.push(`🔎 WiredAlter WHOIS Report: ${result.normalized}${result.unicode_name && result.is_idn ? ` (${result.unicode_name})` : ''}`);
    lines.push(divider);

    if (result.is_subdomain && result.registrable_domain) {
        lines.push(`Note:       Registration shown for apex domain ${result.registrable_domain}`);
    }
    lines.push(`Type:       ${result.type.toUpperCase()} | Source: ${result.method}${result.source ? ` (${result.source})` : ''}${result.cached ? ' [CACHED]' : ''}`);

    if (result.availability === 'available') {
        lines.push(`Status:     UNREGISTERED / AVAILABLE`);
    } else if (result.availability === 'reserved' && result.reserved_info) {
        lines.push(`Status:     RESERVED (${result.reserved_info.category} - ${result.reserved_info.rfc})`);
    }

    if (result.type === 'domain' && result.registrar) {
        if (result.registrar.name) {
            const iana = result.registrar.iana_id ? ` (IANA ID: ${result.registrar.iana_id})` : '';
            lines.push(`Registrar:  ${result.registrar.name}${iana}`);
        }
        if (result.registrar.abuse_email) {
            lines.push(`Abuse:      ${result.registrar.abuse_email}${result.registrar.abuse_phone ? ` | ${result.registrar.abuse_phone}` : ''}`);
        }
        if (result.dates?.expires) {
            const days = typeof result.dates.days_until_expiry === 'number'
                ? (result.dates.days_until_expiry >= 0 ? ` (${result.dates.days_until_expiry} days left)` : ` (EXPIRED ${Math.abs(result.dates.days_until_expiry)} days ago)`)
                : '';
            lines.push(`Expires:    ${result.dates.expires}${days}`);
        }
        if (result.dnssec && result.dnssec.signed !== null) {
            lines.push(`DNSSEC:     ${result.dnssec.signed ? 'Signed (DS Present)' : 'Unsigned'}`);
        }
        if (result.statuses && result.statuses.length > 0) {
            lines.push(`Locks/EPP:  ${result.statuses.map(s => s.label).join(', ')}`);
        }
    }

    if (result.type === 'ip') {
        if (result.ip_info) {
            lines.push(`Location:   ${result.ip_info.city || 'N/A'}, ${result.ip_info.country || 'N/A'}`);
            lines.push(`Provider:   ${result.ip_info.org || 'N/A'}${result.ip_info.asn ? ` (${result.ip_info.asn})` : ''}`);
            if (result.ip_info.is_proxy) {
                lines.push(`Security:   WARNING - Identified as ${result.ip_info.proxy_type}`);
            }
        }
        if (result.network) {
            if (result.network.cidr || result.network.name) {
                lines.push(`Allocation: ${[result.network.cidr, result.network.name, result.network.rir].filter(Boolean).join(' | ')}`);
            }
            if (result.network.abuse_email) {
                lines.push(`Abuse:      ${result.network.abuse_email}`);
            }
        }
        if (result.dns?.ptr?.length > 0) {
            lines.push(`PTR (rDNS): ${result.dns.ptr.join(', ')}`);
        }
    }

    if (result.type === 'asn' && result.asn) {
        if (result.asn.name || result.asn.org) {
            lines.push(`Network:    ${[result.asn.name, result.asn.org].filter(Boolean).join(' — ')}`);
        }
        if (result.asn.rir || result.asn.country) {
            lines.push(`Registry:   ${[result.asn.rir, result.asn.country].filter(Boolean).join(' | ')}`);
        }
        if (result.asn.abuse_email) {
            lines.push(`Abuse:      ${result.asn.abuse_email}`);
        }
    }

    if (result.dns && result.type === 'domain') {
        const hasRecords = result.dns.v4.length > 0 || result.dns.v6.length > 0 || result.dns.mx.length > 0;
        if (hasRecords) {
            lines.push(divider);
            if (result.dns.v4.length > 0) lines.push(`IPv4:       ${result.dns.v4.join(', ')}`);
            if (result.dns.v6.length > 0) lines.push(`IPv6:       ${result.dns.v6.join(', ')}`);
            if (result.dns.mx.length > 0) {
                const provider = result.dns.mail_provider ? ` [${result.dns.mail_provider}]` : '';
                lines.push(`Mail (MX):  ${result.dns.mx.slice(0, 3).map(m => m.exchange).join(', ')}${provider}`);
            }
            const emailAuth = [
                result.dns.has_spf ? 'SPF ✓' : 'SPF ✗',
                result.dns.has_dmarc ? `DMARC ✓${result.dns.dmarc_policy ? ` (${result.dns.dmarc_policy})` : ''}` : 'DMARC ✗'
            ].join(' | ');
            lines.push(`Mail Auth:  ${emailAuth}`);
        }
    }

    lines.push(divider);
    lines.push((result.raw || '[WHOIS Data Unavailable]').trim());
    lines.push(divider);
    lines.push('');
    return lines.join('\n');
}

// --- RATE LIMITING ---
const lookupLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 60, // 60 lookups per 15 minutes per IP
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res, next, options) => {
        if (isCli(req.headers['user-agent'])) {
            res.status(options.statusCode).send(`\n[ERROR] ${options.message.error}\n\n`);
        } else {
            res.status(options.statusCode).json(options.message);
        }
    },
    message: { error: 'Too many WHOIS requests from this IP. Please try again after 15 minutes.' }
});

// --- ROUTES ---
app.get('/health', (req, res) => {
    res.json({
        status: 'ok',
        uptime_s: Math.floor(process.uptime()),
        cache_entries: cache.size
    });
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'views', 'index.html')));
app.get('/terms', (req, res) => res.sendFile(path.join(__dirname, 'views', 'terms.html')));

// Enable CORS on public API endpoints
app.use('/api', cors());

app.get('/api/lookup/{*queryPath}', lookupLimiter, async (req, res) => {
    // Express 5 wildcard param can be an array of segments or string (supports bare IPv6 or URLs)
    const rawParam = Array.isArray(req.params.queryPath)
        ? req.params.queryPath.join('/')
        : (req.params.queryPath || '');
    const ua = req.headers['user-agent'];

    try {
        const response = await performLookup(rawParam);
        if (isCli(ua)) {
            res.header('Content-Type', 'application/json; charset=utf-8');
            return res.send(JSON.stringify(response, null, 2) + '\n');
        }
        return res.json(response);
    } catch (err) {
        const code = err.statusCode || 500;
        return res.status(code).json({ error: err.message || 'Lookup failed.' });
    }
});

// Direct Path Route: CLI gets formatted text report; Browser gets Web UI pre-loaded for /:query
app.get('/:query', (req, res, next) => {
    const q = req.params.query;
    if (!q || STATIC_ASSET_RE.test(q)) return next();

    const parsed = parseInput(q);
    if (!parsed.valid) return next();

    req.parsedQuery = parsed;
    if (isCli(req.headers['user-agent'])) {
        return lookupLimiter(req, res, next);
    }
    return next();
}, async (req, res, next) => {
    if (!req.parsedQuery) return next();

    const ua = req.headers['user-agent'];
    if (isCli(ua)) {
        try {
            const result = await performLookup(req.params.query);
            res.header('Content-Type', 'text/plain; charset=utf-8');
            return res.send(formatCliReport(result));
        } catch (err) {
            return res.status(err.statusCode || 500).send(`\n[ERROR] ${err.message || 'Lookup failed.'}\n\n`);
        }
    }

    // Browser visit to /google.com or /1.1.1.1 or /AS15169 -> serve SPA which auto-runs lookup
    return res.sendFile(path.join(__dirname, 'views', 'index.html'));
});

const PORT = process.env.PORT || 3000;

if (require.main === module) {
    const server = app.listen(PORT, () => {
        console.log(`🚀 WiredAlter WHOIS Service running on port ${PORT}`);
    });

    const shutdown = (signal) => {
        console.log(`Received ${signal}, shutting down gracefully...`);
        server.close(() => process.exit(0));
        setTimeout(() => process.exit(1), 5000).unref();
    };
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
}

module.exports = { app, performLookup, cache, formatCliReport };
