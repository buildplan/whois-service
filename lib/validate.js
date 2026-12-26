'use strict';

const net = require('net');
const { domainToASCII, domainToUnicode } = require('url');
const { parse: parseTld } = require('tldts');

const SPECIAL_TLDS = new Set([
    'localhost', 'local', 'internal', 'invalid', 'test', 'onion', 'arpa'
]);

function ipv4ToInt(ip) {
    const parts = ip.split('.').map(Number);
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr4(ipInt, baseIp, prefix) {
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (ipInt & mask) === (ipv4ToInt(baseIp) & mask);
}

function classifySpecialIpv4(ip) {
    const n = ipv4ToInt(ip);
    if (inCidr4(n, '127.0.0.0', 8)) return { category: 'Loopback', rfc: 'RFC 1122', summary: 'Localhost loopback address range (127.0.0.0/8); not routed on the public Internet.' };
    if (inCidr4(n, '10.0.0.0', 8)) return { category: 'Private Network', rfc: 'RFC 1918', summary: 'Private LAN address block (10.0.0.0/8); reserved for internal networks.' };
    if (inCidr4(n, '172.16.0.0', 12)) return { category: 'Private Network', rfc: 'RFC 1918', summary: 'Private LAN address block (172.16.0.0/12); reserved for internal networks.' };
    if (inCidr4(n, '192.168.0.0', 16)) return { category: 'Private Network', rfc: 'RFC 1918', summary: 'Private LAN address block (192.168.0.0/16); reserved for internal networks.' };
    if (inCidr4(n, '100.64.0.0', 10)) return { category: 'Carrier-Grade NAT', rfc: 'RFC 6598', summary: 'Shared Address Space (100.64.0.0/10) used by ISPs for Carrier-Grade NAT.' };
    if (inCidr4(n, '169.254.0.0', 16)) return { category: 'Link-Local', rfc: 'RFC 3927', summary: 'Autoconfiguration link-local address range (169.254.0.0/16).' };
    if (inCidr4(n, '0.0.0.0', 8)) return { category: 'Current Network', rfc: 'RFC 1122', summary: 'Reserved "this host on this network" source range (0.0.0.0/8).' };
    if (inCidr4(n, '192.0.2.0', 24) || inCidr4(n, '198.51.100.0', 24) || inCidr4(n, '203.0.113.0', 24)) {
        return { category: 'Documentation (TEST-NET)', rfc: 'RFC 5737', summary: 'Reserved exclusively for documentation and example code; never routed publicly.' };
    }
    if (inCidr4(n, '198.18.0.0', 15)) return { category: 'Benchmarking', rfc: 'RFC 2544', summary: 'Reserved for network device benchmark testing (198.18.0.0/15).' };
    if (inCidr4(n, '224.0.0.0', 4)) return { category: 'Multicast', rfc: 'RFC 5771', summary: 'IPv4 multicast address space (224.0.0.0/4).' };
    if (inCidr4(n, '240.0.0.0', 4)) return { category: 'Reserved', rfc: 'RFC 1112', summary: 'Reserved for future use / limited broadcast (240.0.0.0/4).' };
    return null;
}

function expandIpv6FirstHextets(ip) {
    // Handle IPv4-mapped IPv6 like ::ffff:192.168.1.1
    const lower = ip.toLowerCase();
    const v4Mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4Mapped && net.isIPv4(v4Mapped[1])) {
        const inner = classifySpecialIpv4(v4Mapped[1]);
        return { mappedV4: v4Mapped[1], inner };
    }

    const [left, right] = lower.split('::');
    const leftParts = left ? left.split(':').filter(Boolean) : [];
    const rightParts = right !== undefined ? (right ? right.split(':').filter(Boolean) : []) : [];
    const missing = right !== undefined ? Math.max(0, 8 - (leftParts.length + rightParts.length)) : 0;
    const full = [...leftParts, ...Array(missing).fill('0'), ...rightParts].map(h => parseInt(h || '0', 16));
    return { hextets: full };
}

function classifySpecialIpv6(ip) {
    const lower = ip.toLowerCase();
    if (lower === '::') return { category: 'Unspecified', rfc: 'RFC 4291', summary: 'Unspecified IPv6 address (::/128).' };
    if (lower === '::1') return { category: 'Loopback', rfc: 'RFC 4291', summary: 'IPv6 localhost loopback address (::1/128).' };

    const expanded = expandIpv6FirstHextets(lower);
    if (expanded.mappedV4) {
        if (expanded.inner) {
            return {
                category: `IPv4-Mapped (${expanded.inner.category})`,
                rfc: `${expanded.inner.rfc} / RFC 4291`,
                summary: `IPv4-mapped IPv6 address wrapping ${expanded.mappedV4}: ${expanded.inner.summary}`
            };
        }
        return null;
    }

    const h = expanded.hextets || [];
    const h0 = h[0] || 0;
    const h1 = h[1] || 0;

    if ((h0 & 0xfe00) === 0xfc00) {
        return { category: 'Unique Local Address (ULA)', rfc: 'RFC 4193', summary: 'Private IPv6 Unique Local Address range (fc00::/7); not routed on the global Internet.' };
    }
    if ((h0 & 0xffc0) === 0xfe80) {
        return { category: 'Link-Local', rfc: 'RFC 4291', summary: 'IPv6 link-local unicast address range (fe80::/10).' };
    }
    if (h0 === 0x2001 && h1 === 0x0db8) {
        return { category: 'Documentation', rfc: 'RFC 3849', summary: 'IPv6 address prefix reserved for documentation (2001:db8::/32).' };
    }
    if ((h0 & 0xff00) === 0xff00) {
        return { category: 'Multicast', rfc: 'RFC 4291', summary: 'IPv6 multicast address space (ff00::/8).' };
    }
    if (h0 === 0x0100 && h1 === 0 && (h[2] || 0) === 0 && (h[3] || 0) === 0) {
        return { category: 'Discard-Only', rfc: 'RFC 6666', summary: 'IPv6 discard prefix (100::/64).' };
    }
    return null;
}

function classifySpecialAsn(num) {
    if (num === 0 || num === 65535 || num === 4294967295) {
        return { category: 'Reserved ASN', rfc: 'RFC 7300', summary: 'Reserved by IANA and not assignable to any network operator.' };
    }
    if (num === 23456) {
        return { category: 'AS_TRANS', rfc: 'RFC 6793', summary: 'Reserved 2-byte transition ASN (AS23456) for 4-byte ASN compatibility.' };
    }
    if ((num >= 64496 && num <= 64511) || (num >= 65536 && num <= 65551)) {
        return { category: 'Documentation ASN', rfc: 'RFC 5398', summary: 'Reserved for documentation and sample configurations.' };
    }
    if ((num >= 64512 && num <= 65534) || (num >= 4200000000 && num <= 4294967294)) {
        return { category: 'Private Use ASN', rfc: 'RFC 6996', summary: 'Reserved for private internal BGP routing; not announced in the global DFZ.' };
    }
    if (num >= 65552 && num <= 131071) {
        return { category: 'IANA Reserved ASN', rfc: 'IANA Registry', summary: 'Unallocated reserved ASN block.' };
    }
    return null;
}

/**
 * Clean, validate, and classify any user input (Domain, Subdomain, URL, IDN, IPv4, IPv6, ASN).
 */
function parseInput(rawInput) {
    if (typeof rawInput !== 'string') {
        return { valid: false, error: 'Query is required.' };
    }

    let candidate = rawInput.trim();
    if (!candidate || candidate.length > 512) {
        return { valid: false, error: 'Invalid query length.' };
    }

    // Strip URL scheme, credentials, path, query string, hash
    candidate = candidate.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
    candidate = candidate.replace(/^\/\//, '');
    candidate = candidate.split(/[/?#]/)[0];
    if (candidate.includes('@')) {
        candidate = candidate.split('@').pop();
    }

    // Handle bracketed IPv6 with optional port: [2001:4860:4860::8888]:443
    const bracketMatch = candidate.match(/^\[([^\]]+)\](?::\d+)?$/);
    if (bracketMatch) {
        candidate = bracketMatch[1];
    } else if (/^[^:]+:\d+$/.test(candidate)) {
        // Strip :port from host:port or ipv4:port (leaves unbracketed IPv6 untouched since IPv6 has >= 2 colons)
        candidate = candidate.replace(/:\d+$/, '');
    }

    // Strip trailing dots
    candidate = candidate.replace(/\.+$/, '').trim();

    if (!candidate || candidate.length > 253) {
        return { valid: false, error: 'Invalid format.' };
    }

    // 1. Check ASN (e.g. "AS15169", "as13335", or bare integer "15169")
    const asnMatch = candidate.match(/^(?:AS)?(\d{1,10})$/i);
    if (asnMatch) {
        const num = Number(asnMatch[1]);
        if (!Number.isSafeInteger(num) || num < 0 || num > 4294967295) {
            return { valid: false, error: 'ASN out of valid 32-bit range (0 - 4294967295).' };
        }
        const reservedInfo = classifySpecialAsn(num);
        return {
            valid: true,
            type: 'asn',
            rawInput: rawInput.trim(),
            normalized: `AS${num}`,
            lookupQuery: String(num),
            asnNumber: num,
            isReserved: Boolean(reservedInfo),
            reservedInfo
        };
    }

    // 2. Check IPv4 / IPv6
    const ipVersion = net.isIP(candidate);
    if (ipVersion === 4 || ipVersion === 6) {
        const canonicalIp = ipVersion === 6 ? candidate.toLowerCase() : candidate;
        const reservedInfo = ipVersion === 4
            ? classifySpecialIpv4(canonicalIp)
            : classifySpecialIpv6(canonicalIp);

        return {
            valid: true,
            type: 'ip',
            ipVersion,
            rawInput: rawInput.trim(),
            normalized: canonicalIp,
            lookupQuery: canonicalIp,
            isReserved: Boolean(reservedInfo),
            reservedInfo
        };
    }

    // 3. Check Domain / Subdomain / IDN
    if (candidate.toLowerCase() === 'localhost' || candidate.toLowerCase().endsWith('.home.arpa')) {
        return {
            valid: true,
            type: 'domain',
            rawInput: rawInput.trim(),
            normalized: candidate.toLowerCase(),
            lookupQuery: candidate.toLowerCase(),
            registrableDomain: candidate.toLowerCase(),
            dnsTarget: candidate.toLowerCase(),
            unicodeName: candidate.toLowerCase(),
            unicodeQuery: candidate.toLowerCase(),
            isIdn: false,
            isSubdomain: false,
            isReserved: true,
            reservedInfo: {
                category: 'Special-Use Domain',
                rfc: 'RFC 6761 / RFC 8375',
                summary: 'Reserved special-use domain name for local networks; not registered in public DNS/WHOIS.'
            }
        };
    }

    if (!candidate.includes('.')) {
        return { valid: false, error: 'Invalid format. Enter a valid domain (e.g. google.com), IP, or ASN (e.g. AS15169).' };
    }

    const ascii = domainToASCII(candidate.toLowerCase());
    if (!ascii || ascii.length > 253) {
        return { valid: false, error: 'Invalid domain name.' };
    }

    const labels = ascii.split('.');
    const validLabels = labels.length >= 2 && labels.every(
        l => l.length >= 1 && l.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(l)
    );
    // TLD cannot be all digits
    const tldLabel = labels[labels.length - 1];
    if (!validLabels || /^\d+$/.test(tldLabel) || tldLabel.length < 2) {
        return { valid: false, error: 'Invalid domain format.' };
    }

    if (SPECIAL_TLDS.has(tldLabel)) {
        return {
            valid: true,
            type: 'domain',
            rawInput: rawInput.trim(),
            normalized: ascii,
            lookupQuery: ascii,
            registrableDomain: ascii,
            dnsTarget: ascii,
            unicodeName: domainToUnicode(ascii) || ascii,
            unicodeQuery: domainToUnicode(ascii) || ascii,
            isIdn: ascii.includes('xn--'),
            isSubdomain: false,
            tld: tldLabel,
            isReserved: true,
            reservedInfo: {
                category: 'Special-Use TLD',
                rfc: 'RFC 6761',
                summary: `The .${tldLabel} top-level domain is reserved for special/local use and has no public WHOIS registration.`
            }
        };
    }

    // Extract ICANN registrable domain (disable private domains so foo.github.io -> github.io for WHOIS)
    const parsed = parseTld(ascii, { allowPrivateDomains: false });
    let registrableDomain = parsed.domain;

    // Special UK Government portal case: gov.uk and www.gov.uk refer to the UK Gov apex domain itself
    if (ascii === 'gov.uk' || ascii === 'www.gov.uk') {
        registrableDomain = 'gov.uk';
    }

    if (!registrableDomain) {
        // If user entered a bare multi-part public suffix itself (e.g. "co.uk" or "ac.uk"), reject cleanly
        if (parsed.publicSuffix && parsed.publicSuffix === ascii) {
            return { valid: false, error: `"${ascii}" is a public TLD suffix, not a registrable domain.` };
        }
        // Fallback for brand-new TLDs not yet in PSL
        registrableDomain = labels.slice(-2).join('.');
    }

    const unicodeName = domainToUnicode(registrableDomain) || registrableDomain;
    const unicodeQuery = domainToUnicode(ascii) || ascii;

    return {
        valid: true,
        type: 'domain',
        rawInput: rawInput.trim(),
        normalized: ascii,
        lookupQuery: registrableDomain,
        registrableDomain,
        dnsTarget: ascii,
        unicodeName,
        unicodeQuery,
        isIdn: registrableDomain.includes('xn--') || ascii.includes('xn--'),
        isSubdomain: ascii !== registrableDomain,
        tld: parsed.publicSuffix || tldLabel,
        isReserved: false,
        reservedInfo: null
    };
}

function isSafePublicHttpsUrl(urlStr) {
    try {
        const u = new URL(urlStr);
        if (u.protocol !== 'https:') return false;
        const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return false;
        const ipVer = net.isIP(host);
        if (ipVer === 4 && classifySpecialIpv4(host)) return false;
        if (ipVer === 6 && classifySpecialIpv6(host)) return false;
        return true;
    } catch {
        return false;
    }
}

module.exports = {
    parseInput,
    classifySpecialIpv4,
    classifySpecialIpv6,
    classifySpecialAsn,
    isSafePublicHttpsUrl
};
