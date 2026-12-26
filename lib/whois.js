'use strict';

const { execFile } = require('child_process');
const util = require('util');
const whois = require('whois');
const { resolveHostIpv4 } = require('./dns');
const { parseStatusList } = require('./epp-status');
const { computeLifecycle } = require('./rdap');

const npmLookupPromise = util.promisify(whois.lookup);
const IS_DEBUG = process.env.DEBUG === 'true';

function debugLog(...args) {
    if (IS_DEBUG) {
        console.log('[DEBUG]', ...args);
    }
}

const MANUAL_SERVERS = {
    uk: 'whois.nic.uk',
    co: 'whois.nic.co',
    io: 'whois.nic.io',
    ai: 'whois.nic.ai',
    me: 'whois.nic.me',
    gov: 'whois.nic.gov',
    id: 'whois.pandi.or.id',
    org: 'whois.publicinterestregistry.net',
    jp: 'whois.jprs.jp',
    de: 'whois.denic.de',
    eu: 'whois.eu'
};

const NOT_FOUND_PHRASES = [
    'no such domain',
    'no match for',
    'not found',
    'domain not found',
    'no entries found',
    'no data found',
    'status: free',
    'status: available',
    'is free',
    'no object found'
];

function isNotFoundOutput(rawText) {
    if (!rawText) return false;
    const lower = rawText.trim().toLowerCase();
    return NOT_FOUND_PHRASES.some(p => lower.includes(p));
}

function lookupLinux(query, server = null) {
    return new Promise((resolve, reject) => {
        if (!/^[a-zA-Z0-9.:-]+$/.test(query)) {
            return reject(new Error('Invalid characters'));
        }

        const args = [];
        // Debian/GNU whois supports --verbose; macOS/BSD whois does not
        if (process.platform === 'linux') {
            args.push('--verbose');
        }
        if (server) {
            args.push('-h', server);
        }
        args.push(query);

        debugLog('Executing /usr/bin/whois', server ? `(server: ${server})` : '');

        execFile('/usr/bin/whois', args, { timeout: 15000, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
            const output = (stdout || '') + (stderr || '');

            if (output.includes('Name or service not known') ||
                output.includes('Temporary failure') ||
                output.includes('Connection refused') ||
                output.includes('getaddrinfo')) {
                return reject(new Error('Network/DNS Error'));
            }

            if (!server) {
                const cleanOut = output.trim().toLowerCase();
                const isTooShort = cleanOut.length < 65;
                const hasFailureText = NOT_FOUND_PHRASES.some(p => cleanOut.includes(p)) || cleanOut.includes('no match');

                if (isTooShort || hasFailureText) {
                    debugLog(`Tier 2 Reject (len=${cleanOut.length})`);
                    const err = new Error('FALLBACK_TRIGGERED');
                    err.rawOutput = output;
                    return reject(err);
                }
            }

            if (error && output.length < 20) return reject(error);
            resolve(output);
        });
    });
}

async function lookupDeep(query) {
    const cleanQuery = query.toLowerCase();

    // 1. UK Public Sector Override (Jisc)
    if (cleanQuery.endsWith('.gov.uk') || cleanQuery.endsWith('.ac.uk')) {
        const raw = await lookupLinux(query, 'whois.ja.net');
        return { raw, source: 'whois.ja.net' };
    }

    const tld = cleanQuery.split('.').pop();
    let realServer = MANUAL_SERVERS[tld];

    // 2. IANA Referral Discovery
    if (!realServer) {
        const ianaRaw = await lookupLinux(tld, 'whois.iana.org');
        const match = ianaRaw.match(/(?:refer|whois):\s*([^\s\n]+)/i);
        if (match && match[1]) {
            realServer = match[1].trim();
        } else {
            throw new Error('No referral found in IANA response');
        }
    }

    const serverIP = await resolveHostIpv4(realServer);
    const raw = await lookupLinux(query, serverIP);
    return { raw, source: realServer };
}

async function lookupNpm(query) {
    const options = { follow: 2, timeout: 6000 };
    if (query.toLowerCase().endsWith('.eu')) options.server = 'whois.eu';
    const raw = await npmLookupPromise(query, options);
    return { raw, source: options.server || 'whois-npm' };
}

/**
 * Rich parser for legacy plain-text WHOIS output (Domains, IPs, ASNs).
 */
function parseLegacyWhois(rawData, type, query) {
    if (!rawData) return null;

    const extract = (regex) => {
        const m = rawData.match(regex);
        return m && m[1] ? m[1].trim() : null;
    };

    const extractAll = (regex, prefixRegex) => {
        return (rawData.match(regex) || [])
            .map(line => line.replace(prefixRegex, '').trim())
            .filter(Boolean);
    };

    if (type === 'ip') {
        const rawStatuses = extractAll(/^(?:status|NetType):\s*(.+)$/gim, /^(?:status|NetType):\s*/i);
        const statuses = parseStatusList(rawStatuses);
        const rirMatch = rawData.match(/\b(ARIN|RIPE|APNIC|LACNIC|AFRINIC)\b/i);

        return {
            registrar: null,
            dates: computeLifecycle({
                created: extract(/^(?:RegDate|created):\s*(.+)$/im),
                expires: null,
                updated: extract(/^(?:Updated|last-modified|changed):\s*(.+)$/im),
                transferred: null,
                rdap_updated: null
            }),
            dnssec: null,
            statuses,
            contacts: null,
            nameservers: [],
            network: {
                handle: extract(/^(?:NetHandle|nic-hdl):\s*(.+)$/im),
                name: extract(/^(?:NetName|netname):\s*(.+)$/im),
                cidr: extract(/^(?:CIDR|route|route6):\s*(.+)$/im),
                cidrs: [],
                start_address: null,
                end_address: null,
                ip_version: query.includes(':') ? 'v6' : 'v4',
                type: extract(/^(?:NetType|status):\s*(.+)$/im),
                country: extract(/^(?:Country|country):\s*([A-Za-z]{2})\b/im)?.toUpperCase() || null,
                parent_handle: extract(/^(?:Parent):\s*(.+)$/im),
                rir: rirMatch ? (rirMatch[1].toUpperCase() === 'RIPE' ? 'RIPE NCC' : rirMatch[1].toUpperCase()) : null,
                org: extract(/^(?:OrgName|org-name|descr|owner):\s*(.+)$/im),
                abuse_email: extract(/^(?:OrgAbuseEmail|abuse-mailbox|e-mail):\s*(\S+@\S+)$/im),
                abuse_phone: extract(/^(?:OrgAbusePhone|phone):\s*(.+)$/im),
                created: extract(/^(?:RegDate|created):\s*(.+)$/im),
                updated: extract(/^(?:Updated|last-modified):\s*(.+)$/im),
                statuses,
                source_server: 'whois'
            },
            asn: null
        };
    }

    if (type === 'asn') {
        const rawStatuses = extractAll(/^(?:status):\s*(.+)$/gim, /^status:\s*/i);
        const statuses = parseStatusList(rawStatuses);
        const rirMatch = rawData.match(/\b(ARIN|RIPE|APNIC|LACNIC|AFRINIC)\b/i);
        const formattedAsn = /^AS/i.test(query) ? query.toUpperCase() : `AS${query}`;

        return {
            registrar: null,
            dates: computeLifecycle({
                created: extract(/^(?:RegDate|created):\s*(.+)$/im),
                expires: null,
                updated: extract(/^(?:Updated|last-modified):\s*(.+)$/im),
                transferred: null,
                rdap_updated: null
            }),
            dnssec: null,
            statuses,
            contacts: null,
            nameservers: [],
            network: null,
            asn: {
                number: formattedAsn,
                handle: extract(/^(?:ASHandle|aut-num):\s*(.+)$/im) || formattedAsn,
                name: extract(/^(?:ASName|as-name):\s*(.+)$/im),
                org: extract(/^(?:OrgName|org-name|descr|owner):\s*(.+)$/im),
                country: extract(/^(?:Country|country):\s*([A-Za-z]{2})\b/im)?.toUpperCase() || null,
                rir: rirMatch ? (rirMatch[1].toUpperCase() === 'RIPE' ? 'RIPE NCC' : rirMatch[1].toUpperCase()) : null,
                range: formattedAsn,
                type: null,
                abuse_email: extract(/^(?:OrgAbuseEmail|abuse-mailbox):\s*(\S+@\S+)$/im),
                abuse_phone: extract(/^(?:OrgAbusePhone|phone):\s*(.+)$/im),
                created: extract(/^(?:RegDate|created):\s*(.+)$/im),
                updated: extract(/^(?:Updated|last-modified):\s*(.+)$/im),
                statuses,
                source_server: 'whois'
            }
        };
    }

    // Domain parsing (covers ICANN, Nominet .uk, Jisc .gov.uk/.ac.uk, JPRS .jp, DENIC .de, EURid .eu, etc.)
    const extractMultilineField = (labelRe) => {
        const m = rawData.match(new RegExp(`(?:${labelRe}):\\s*(?:\\r?\\n[ \\t]+)?([^\\n\\r]+)`, 'i'));
        return m && m[1] ? m[1].trim() : null;
    };

    const normalizeHumanDate = (str) => {
        if (!str) return null;
        // Preserve already-structured ISO 8601 timestamps untouched
        if (/^\d{4}-\d{2}-\d{2}/.test(str.trim())) return str.trim();
        const cleaned = str
            .replace(/^(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)\s+/i, '')
            .replace(/\b(\d{1,2})(?:st|nd|rd|th)\b/gi, '$1')
            .trim();
        // Anchor date-only strings to UTC so local DST/BST offsets never shift the calendar day
        const hasTime = /\d{1,2}:\d{2}/.test(cleaned);
        const ms = Date.parse(hasTime ? cleaned : `${cleaned} UTC`);
        return !Number.isNaN(ms) ? new Date(ms).toISOString().slice(0, 10) : str.trim();
    };

    const registrarName = extract(/(?:Registrar:|Sponsoring Registrar:|\[Organization\]|org-name:)\s*([^\n\r]+)/i)
        || extractMultilineField('Domain Registered By|Registered By');
    const ianaId = extract(/Registrar IANA ID:\s*(\d+)/i);
    const registrarUrl = extract(/Registrar URL:\s*(https?:\/\/\S+)/i);
    const abuseEmail = extract(/(?:Registrar Abuse Contact Email|Abuse Contact Email|abuse-mailbox):\s*(\S+@\S+)/i);
    const abusePhone = extract(/(?:Registrar Abuse Contact Phone|Abuse Contact Phone):\s*([^\n\r]+)/i);
    const registryId = extract(/(?:Registry Domain ID|Domain ID):\s*([^\n\r]+)/i);

    const rawCreated = extract(/(?:Creation Date:|Created:|Registered on:|\[Registered Date\]|created:)\s*([^\n\r]+)/i)
        || extractMultilineField('Entry created');
    const rawExpires = extract(/(?:Registry Expiry Date:|Registrar Registration Expiration Date:|Expir\w+ Date:|Expiry date:|\[Expires on\]|\[Expires\]|fh-expiry:)\s*([^\n\r]+)/i)
        || extract(/\[State\]\s*Connected \(([^)]+)\)/i)
        || extractMultilineField('Renewal date');
    const rawUpdated = extract(/(?:Updated Date:|Last Updated:|Last updated:|\[Last Updated\]|\[Last Update\]|changed:|Last-Modified:)\s*([^\n\r]+)/i)
        || extractMultilineField('Entry updated');

    const created = normalizeHumanDate(rawCreated);
    const expires = normalizeHumanDate(rawExpires);
    const updated = normalizeHumanDate(rawUpdated);

    const nsMap = new Map();
    const addNs = (hostRaw, ipRaw = null) => {
        const host = String(hostRaw || '').replace(/\.$/, '').toLowerCase();
        if (!host || !host.includes('.')) return;
        if (!nsMap.has(host)) nsMap.set(host, { host, v4: [], v6: [] });
        if (ipRaw) {
            const entry = nsMap.get(host);
            if (ipRaw.includes(':') && !entry.v6.includes(ipRaw)) entry.v6.push(ipRaw);
            else if (/^\d+\.\d+\.\d+\.\d+$/.test(ipRaw) && !entry.v4.includes(ipRaw)) entry.v4.push(ipRaw);
        }
    };

    for (const line of (rawData.match(/(?:Name Server:|\[Name Server\]|nserver:)\s*([^\n\r]+)/gi) || [])) {
        const cleaned = line.replace(/(?:Name Server:|\[Name Server\]|nserver:)\s*/i, '').trim();
        const parts = cleaned.split(/\s+/);
        addNs(parts[0], parts[1] || null);
    }

    // Support Nominet "Name servers:" and Jisc "Servers:" indented blocks (including glue IPs)
    if (nsMap.size === 0) {
        const blockMatch = rawData.match(/(?:Name servers?|Servers):\s*\r?\n((?:[ \t]+[^\n\r]+\r?\n?)+)/i);
        if (blockMatch) {
            for (const rawLine of blockMatch[1].split(/\r?\n/)) {
                const parts = rawLine.trim().split(/\s+/);
                if (parts[0]) addNs(parts[0], parts[1] || null);
            }
        }
    }

    const rawStatuses = extractAll(/(?:Domain Status|Registration status|Status):\s*([^\n\r]+)/gi, /(?:Domain Status|Registration status|Status):\s*/i);
    const statuses = parseStatusList(rawStatuses);

    const dnssecRaw = extract(/DNSSEC:\s*([^\n\r]+)/i);
    let dnssecSigned = null;
    if (dnssecRaw) {
        if (/signed/i.test(dnssecRaw) && !/unsigned/i.test(dnssecRaw)) dnssecSigned = true;
        else if (/unsigned|inactive|no/i.test(dnssecRaw)) dnssecSigned = false;
    }

    const regOrg = extract(/(?:Registrant Organization|Registrant):\s*([^\n\r]+)/i)
        || extractMultilineField('Registered For|Domain Owner');
    const regCountry = extract(/Registrant Country:\s*([A-Za-z]{2})\b/i);
    const isRedacted = /redacted|privacy|data protected|gdpr|withheld/i.test(rawData);

    const cleanOrg = regOrg && !/redacted|privacy|withheld|not disclosed/i.test(regOrg) ? regOrg : null;

    return {
        registrar: {
            name: registrarName,
            iana_id: ianaId,
            url: registrarUrl,
            abuse_email: abuseEmail,
            abuse_phone: abusePhone,
            registry_id: registryId,
            reseller: extract(/Reseller:\s*([^\n\r]+)/i)
        },
        dates: computeLifecycle({
            created,
            expires,
            updated,
            transferred: null,
            rdap_updated: null
        }),
        dnssec: {
            signed: dnssecSigned,
            zone_signed: null,
            ds_records: []
        },
        statuses,
        contacts: {
            registrant: (cleanOrg || regCountry) ? {
                org: cleanOrg,
                name: null,
                state: extract(/Registrant State\/Province:\s*([^\n\r]+)/i),
                country: regCountry ? regCountry.toUpperCase() : null,
                email: null,
                contact_uri: null
            } : null,
            admin: null,
            tech: null,
            redacted: isRedacted
        },
        nameservers: [...nsMap.values()],
        network: null,
        asn: null
    };
}

module.exports = {
    lookupLinux,
    lookupDeep,
    lookupNpm,
    parseLegacyWhois,
    isNotFoundOutput,
    debugLog
};
