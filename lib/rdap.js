'use strict';

const { parseStatusList } = require('./epp-status');
const { isSafePublicHttpsUrl } = require('./validate');
const { resolveRdapUrl } = require('./rdap-bootstrap');

const DNSSEC_ALGORITHMS = {
    1: 'RSAMD5',
    3: 'DSA',
    5: 'RSASHA1',
    6: 'DSA-NSEC3-SHA1',
    7: 'RSASHA1-NSEC3-SHA1',
    8: 'RSASHA256',
    10: 'RSASHA512',
    12: 'ECC-GOST',
    13: 'ECDSAP256SHA256',
    14: 'ECDSAP384SHA384',
    15: 'ED25519',
    16: 'ED448'
};

const DNSSEC_DIGEST_TYPES = {
    1: 'SHA-1',
    2: 'SHA-256',
    3: 'GOST R 34.11-94',
    4: 'SHA-384'
};

const REDACTED_PATTERNS = [
    /redacted/i,
    /privacy/i,
    /not disclosed/i,
    /data protected/i,
    /gdpr/i,
    /withheld for privacy/i,
    /statutory masking/i
];

function isRedactedValue(val) {
    if (!val || typeof val !== 'string') return false;
    const t = val.trim();
    if (!t) return false;
    return REDACTED_PATTERNS.some(re => re.test(t));
}

function cleanValue(val) {
    if (!val || typeof val !== 'string') return null;
    const t = val.trim();
    if (!t || isRedactedValue(t)) return null;
    return t;
}

function inferRir(hostname, port43) {
    const src = `${hostname || ''} ${port43 || ''}`.toLowerCase();
    if (src.includes('arin.net')) return 'ARIN';
    if (src.includes('ripe.net')) return 'RIPE NCC';
    if (src.includes('apnic.net')) return 'APNIC';
    if (src.includes('lacnic.net')) return 'LACNIC';
    if (src.includes('afrinic.net')) return 'AFRINIC';
    return null;
}

function parseVcard(vcardArray) {
    const info = {
        fn: null,
        org: null,
        email: null,
        phone: null,
        city: null,
        state: null,
        country: null,
        contactUri: null,
        hadRedactedText: false
    };

    if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) return info;

    for (const prop of vcardArray[1]) {
        if (!Array.isArray(prop) || prop.length < 4) continue;
        const [name, params, , val] = prop;
        const key = String(name || '').toLowerCase();

        if (typeof val === 'string' && isRedactedValue(val)) {
            info.hadRedactedText = true;
        }

        if (key === 'fn' && typeof val === 'string') {
            info.fn = info.fn || cleanValue(val);
        } else if (key === 'org') {
            const orgStr = Array.isArray(val) ? val.filter(Boolean).join(', ') : String(val || '');
            if (isRedactedValue(orgStr)) info.hadRedactedText = true;
            info.org = info.org || cleanValue(orgStr);
        } else if (key === 'email' && typeof val === 'string') {
            const em = val.replace(/^mailto:/i, '').trim();
            if (isRedactedValue(em)) info.hadRedactedText = true;
            else if (em) info.email = info.email || em;
        } else if (key === 'tel' && typeof val === 'string') {
            const ph = val.replace(/^tel:/i, '').trim();
            if (isRedactedValue(ph)) info.hadRedactedText = true;
            else if (ph) info.phone = info.phone || ph;
        } else if (key === 'contact-uri' && typeof val === 'string') {
            info.contactUri = info.contactUri || val.trim();
        } else if (key === 'adr') {
            if (params && typeof params.cc === 'string' && params.cc.trim()) {
                info.country = info.country || params.cc.trim().toUpperCase();
            }
            if (Array.isArray(val)) {
                const city = cleanValue(String(val[3] || ''));
                const state = cleanValue(String(val[4] || ''));
                const country = cleanValue(String(val[6] || ''));
                if (city) info.city = info.city || city;
                if (state) info.state = info.state || state;
                if (country) info.country = info.country || country;
            }
        }
    }

    return info;
}

function computeLifecycle(dates) {
    const now = Date.now();
    let ageDays = null;
    let daysUntilExpiry = null;
    let expiryStatus = null;

    if (dates.created) {
        const createdMs = Date.parse(dates.created);
        if (!Number.isNaN(createdMs)) {
            ageDays = Math.max(0, Math.floor((now - createdMs) / 86400000));
        }
    }

    if (dates.expires) {
        const expMs = Date.parse(dates.expires);
        if (!Number.isNaN(expMs)) {
            daysUntilExpiry = Math.ceil((expMs - now) / 86400000);
            if (daysUntilExpiry < 0) expiryStatus = 'expired';
            else if (daysUntilExpiry <= 14) expiryStatus = 'critical';
            else if (daysUntilExpiry <= 60) expiryStatus = 'expiring_soon';
            else expiryStatus = 'healthy';
        }
    }

    return {
        ...dates,
        age_days: ageDays,
        days_until_expiry: daysUntilExpiry,
        expiry_status: expiryStatus
    };
}

function extractEvents(events) {
    const dates = {
        created: null,
        expires: null,
        updated: null,
        transferred: null,
        rdap_updated: null
    };

    if (!Array.isArray(events)) return dates;

    for (const ev of events) {
        if (!ev || !ev.eventAction || !ev.eventDate) continue;
        const action = String(ev.eventAction).toLowerCase();
        if (action === 'registration' && !dates.created) {
            dates.created = ev.eventDate;
        } else if (action === 'expiration' && !dates.expires) {
            dates.expires = ev.eventDate;
        } else if ((action === 'last changed' || action === 'reregistration') && !dates.updated) {
            dates.updated = ev.eventDate;
        } else if (action === 'transfer' && !dates.transferred) {
            dates.transferred = ev.eventDate;
        } else if (action.includes('last update of rdap') && !dates.rdap_updated) {
            dates.rdap_updated = ev.eventDate;
        }
    }
    return dates;
}

function extractEntities(entities) {
    const registrar = {
        name: null,
        iana_id: null,
        url: null,
        abuse_email: null,
        abuse_phone: null,
        reseller: null
    };

    const contacts = {
        registrant: null,
        admin: null,
        tech: null,
        redacted: false,
        redacted_fields: []
    };

    let primaryOrg = null;

    function visit(entityList, parentRoles = []) {
        if (!Array.isArray(entityList)) return;

        for (const entity of entityList) {
            if (!entity || typeof entity !== 'object') continue;
            const roles = Array.isArray(entity.roles) ? entity.roles.map(r => String(r).toLowerCase()) : [];
            const vc = parseVcard(entity.vcardArray);

            if (vc.hadRedactedText) {
                contacts.redacted = true;
            }

            if (roles.includes('registrar')) {
                registrar.name = registrar.name || vc.org || vc.fn || cleanValue(entity.handle);

                if (Array.isArray(entity.publicIds)) {
                    const iana = entity.publicIds.find(p => /iana/i.test(p.type || '') && p.identifier);
                    if (iana) registrar.iana_id = registrar.iana_id || String(iana.identifier).trim();
                }
                if (!registrar.iana_id && entity.handle && /^\d+$/.test(String(entity.handle).trim())) {
                    registrar.iana_id = String(entity.handle).trim();
                }

                if (Array.isArray(entity.links)) {
                    const aboutLink = entity.links.find(l =>
                        l && l.href && /^https?:\/\//i.test(l.href) &&
                        (l.rel === 'about' || (l.type && l.type.includes('text/html')))
                    );
                    if (aboutLink) registrar.url = registrar.url || aboutLink.href;
                }
            }

            if (roles.includes('reseller')) {
                registrar.reseller = registrar.reseller || vc.org || vc.fn;
            }

            if (roles.includes('abuse') || (parentRoles.includes('registrar') && roles.includes('abuse'))) {
                registrar.abuse_email = registrar.abuse_email || vc.email;
                registrar.abuse_phone = registrar.abuse_phone || vc.phone;
            }

            const buildContact = () => {
                const obj = {
                    org: vc.org || null,
                    name: vc.fn && vc.fn !== vc.org ? vc.fn : null,
                    state: vc.state || null,
                    country: vc.country || null,
                    email: vc.email || null,
                    contact_uri: vc.contactUri || null
                };
                const hasAny = Object.values(obj).some(Boolean);
                return hasAny ? obj : null;
            };

            if (roles.includes('registrant')) {
                const c = buildContact();
                if (c) {
                    contacts.registrant = contacts.registrant || c;
                    primaryOrg = primaryOrg || c.org || c.name;
                }
            }
            if (roles.includes('administrative')) {
                const c = buildContact();
                if (c) {
                    contacts.admin = contacts.admin || c;
                    primaryOrg = primaryOrg || c.org || c.name;
                }
            }
            if (roles.includes('technical') || roles.includes('noc')) {
                const c = buildContact();
                if (c) contacts.tech = contacts.tech || c;
            }

            if (!primaryOrg && (vc.org || vc.fn) && !roles.includes('registrar') && !roles.includes('abuse')) {
                primaryOrg = vc.org || vc.fn;
            }

            // Check entity remarks for redaction notices
            if (Array.isArray(entity.remarks)) {
                for (const rem of entity.remarks) {
                    const text = `${rem.title || ''} ${(rem.description || []).join(' ')}`;
                    if (isRedactedValue(text)) contacts.redacted = true;
                }
            }

            if (Array.isArray(entity.entities)) {
                visit(entity.entities, roles);
            }
        }
    }

    visit(entities);
    return { registrar, contacts, primaryOrg };
}

function extractDnssec(secureDNS) {
    if (!secureDNS || typeof secureDNS !== 'object') {
        return { signed: null, zone_signed: null, ds_records: [] };
    }

    const dsRecords = Array.isArray(secureDNS.dsData)
        ? secureDNS.dsData.map(ds => ({
            key_tag: ds.keyTag ?? null,
            algorithm: ds.algorithm ?? null,
            algorithm_name: DNSSEC_ALGORITHMS[ds.algorithm] || (ds.algorithm ? `Algorithm ${ds.algorithm}` : null),
            digest_type: ds.digestType ?? null,
            digest_type_name: DNSSEC_DIGEST_TYPES[ds.digestType] || (ds.digestType ? `Type ${ds.digestType}` : null),
            digest: ds.digest || null
        }))
        : [];

    const hasKeyData = Array.isArray(secureDNS.keyData) && secureDNS.keyData.length > 0;
    const signed = typeof secureDNS.delegationSigned === 'boolean'
        ? secureDNS.delegationSigned
        : (dsRecords.length > 0 || hasKeyData);

    return {
        signed,
        zone_signed: typeof secureDNS.zoneSigned === 'boolean' ? secureDNS.zoneSigned : null,
        ds_records: dsRecords
    };
}

function extractRedactionMetadata(data, contacts) {
    // RFC 9537 "redacted" extension array
    if (Array.isArray(data.redacted) && data.redacted.length > 0) {
        contacts.redacted = true;
        for (const item of data.redacted) {
            const fieldName = item?.name?.description || item?.name?.type;
            if (fieldName && !contacts.redacted_fields.includes(fieldName)) {
                contacts.redacted_fields.push(fieldName);
            }
        }
    }

    for (const list of [data.notices, data.remarks]) {
        if (!Array.isArray(list)) continue;
        for (const item of list) {
            const text = `${item?.title || ''} ${(item?.description || []).join(' ')}`;
            if (isRedactedValue(text)) {
                contacts.redacted = true;
            }
        }
    }
}

function findRelatedRegistrarRdapUrl(data, registryHost) {
    if (!Array.isArray(data.links)) return null;
    for (const link of data.links) {
        if (!link || !link.href || typeof link.href !== 'string') continue;
        const rel = String(link.rel || '').toLowerCase();
        if (rel !== 'related' && rel !== 'registrar') continue;
        if (!isSafePublicHttpsUrl(link.href)) continue;

        try {
            const u = new URL(link.href);
            if (u.hostname.toLowerCase() === (registryHost || '').toLowerCase()) continue;
            if (!/\/domain\//i.test(u.pathname)) continue;
            return u.toString();
        } catch {
            continue;
        }
    }
    return null;
}

function mergeDomainRdap(primary, secondary) {
    if (!secondary) return primary;

    // Registrar fields
    for (const key of ['name', 'iana_id', 'url', 'abuse_email', 'abuse_phone', 'reseller']) {
        if (!primary.registrar[key] && secondary.registrar[key]) {
            primary.registrar[key] = secondary.registrar[key];
        }
    }

    // Dates (preserve primary registry dates, backfill missing ones like transfer)
    for (const key of ['created', 'expires', 'updated', 'transferred', 'rdap_updated']) {
        if (!primary.dates[key] && secondary.dates[key]) {
            primary.dates[key] = secondary.dates[key];
        }
    }
    primary.dates = computeLifecycle(primary.dates);

    // Contacts (thin registries usually have none, thick registrar has org/country or explicit redaction)
    for (const role of ['registrant', 'admin', 'tech']) {
        if (!primary.contacts[role] && secondary.contacts[role]) {
            primary.contacts[role] = secondary.contacts[role];
        } else if (primary.contacts[role] && secondary.contacts[role]) {
            for (const k of Object.keys(secondary.contacts[role])) {
                if (!primary.contacts[role][k] && secondary.contacts[role][k]) {
                    primary.contacts[role][k] = secondary.contacts[role][k];
                }
            }
        }
    }
    if (secondary.contacts.redacted) {
        primary.contacts.redacted = true;
        for (const f of secondary.contacts.redacted_fields) {
            if (!primary.contacts.redacted_fields.includes(f)) {
                primary.contacts.redacted_fields.push(f);
            }
        }
    }

    // Merge extra statuses if any
    if (secondary.statuses.length > 0) {
        const seen = new Set(primary.statuses.map(s => s.code.toLowerCase()));
        for (const st of secondary.statuses) {
            if (!seen.has(st.code.toLowerCase())) {
                seen.add(st.code.toLowerCase());
                primary.statuses.push(st);
            }
        }
    }

    return primary;
}

function normalizeDomainRdapData(data, query, serverHost) {
    const dates = computeLifecycle(extractEvents(data.events));
    const { registrar, contacts } = extractEntities(data.entities);
    extractRedactionMetadata(data, contacts);

    // If no public contacts exist at all on a modern RDAP domain record, mark redacted unless explicitly present
    if (!contacts.registrant && !contacts.admin && !contacts.tech) {
        contacts.redacted = true;
    }

    const dnssec = extractDnssec(data.secureDNS);
    const statuses = parseStatusList(data.status || []);

    const nameserverDetails = Array.isArray(data.nameservers)
        ? data.nameservers
            .filter(ns => ns && (ns.ldhName || ns.unicodeName))
            .map(ns => ({
                host: String(ns.ldhName || ns.unicodeName).replace(/\.$/, '').toLowerCase(),
                v4: Array.isArray(ns.ipAddresses?.v4) ? ns.ipAddresses.v4 : [],
                v6: Array.isArray(ns.ipAddresses?.v6) ? ns.ipAddresses.v6 : []
            }))
        : [];

    // Deduplicate nameservers by host
    const nsMap = new Map();
    for (const ns of nameserverDetails) {
        if (!nsMap.has(ns.host)) nsMap.set(ns.host, ns);
    }
    const dedupedNs = [...nsMap.values()];

    return {
        domain: String(data.ldhName || query).replace(/\.$/, '').toLowerCase(),
        unicode_name: data.unicodeName || null,
        registry_id: data.handle || null,
        source_server: serverHost || data.port43 || 'rdap.org',
        thick_server: null,
        registrar: {
            ...registrar,
            registry_id: data.handle || null
        },
        dates,
        dnssec,
        statuses,
        contacts,
        nameservers: dedupedNs
    };
}

function formatDomainTextReport(norm) {
    const lines = [];
    lines.push(`Domain Name: ${norm.domain.toUpperCase()}`);
    if (norm.registry_id) lines.push(`Registry Domain ID: ${norm.registry_id}`);
    if (norm.registrar.name) lines.push(`Registrar: ${norm.registrar.name}`);
    if (norm.registrar.iana_id) lines.push(`Registrar IANA ID: ${norm.registrar.iana_id}`);
    if (norm.registrar.url) lines.push(`Registrar URL: ${norm.registrar.url}`);
    if (norm.registrar.abuse_email) lines.push(`Registrar Abuse Contact Email: ${norm.registrar.abuse_email}`);
    if (norm.registrar.abuse_phone) lines.push(`Registrar Abuse Contact Phone: ${norm.registrar.abuse_phone}`);
    if (norm.registrar.reseller) lines.push(`Reseller: ${norm.registrar.reseller}`);

    if (norm.dates.created) lines.push(`Creation Date: ${norm.dates.created}`);
    if (norm.dates.updated) lines.push(`Updated Date: ${norm.dates.updated}`);
    if (norm.dates.expires) lines.push(`Registry Expiry Date: ${norm.dates.expires}`);
    if (norm.dates.transferred) lines.push(`Last Transferred Date: ${norm.dates.transferred}`);

    for (const st of norm.statuses) {
        lines.push(`Domain Status: ${st.code}`);
    }

    if (norm.contacts.registrant) {
        const r = norm.contacts.registrant;
        if (r.org) lines.push(`Registrant Organization: ${r.org}`);
        if (r.state) lines.push(`Registrant State/Province: ${r.state}`);
        if (r.country) lines.push(`Registrant Country: ${r.country}`);
    } else if (norm.contacts.redacted) {
        lines.push(`Registrant Contact: REDACTED FOR PRIVACY`);
    }

    for (const ns of norm.nameservers) {
        const glue = [...ns.v4, ...ns.v6];
        lines.push(`Name Server: ${ns.host.toUpperCase()}${glue.length ? ` (${glue.join(', ')})` : ''}`);
    }

    if (norm.dnssec.signed !== null) {
        lines.push(`DNSSEC: ${norm.dnssec.signed ? 'signedDelegation' : 'unsigned'}`);
        for (const ds of norm.dnssec.ds_records) {
            lines.push(`DNSSEC DS Data: ${ds.key_tag} ${ds.algorithm} (${ds.algorithm_name}) ${ds.digest_type} (${ds.digest_type_name})`);
        }
    }

    if (norm.dates.rdap_updated) {
        lines.push(`>>> Last update of RDAP database: ${norm.dates.rdap_updated} <<<`);
    }
    const via = norm.thick_server
        ? `${norm.source_server} + ${norm.thick_server}`
        : norm.source_server;
    lines.push(`\n>>> Data retrieved via RDAP Protocol (${via}) <<<\n`);
    return lines.join('\n');
}

function normalizeIpRdapData(data, query, serverHost) {
    const dates = computeLifecycle(extractEvents(data.events));
    const { registrar, contacts, primaryOrg } = extractEntities(data.entities);
    const statuses = parseStatusList(data.status || []);

    let cidrs = [];
    if (Array.isArray(data.cidr0_cidrs)) {
        cidrs = data.cidr0_cidrs
            .map(c => {
                const prefix = c.v4prefix || c.v6prefix;
                return prefix && c.length !== undefined ? `${prefix}/${c.length}` : null;
            })
            .filter(Boolean);
    }

    const network = {
        handle: data.handle || null,
        name: data.name || null,
        cidr: cidrs.length > 0 ? cidrs.join(', ') : null,
        cidrs,
        start_address: data.startAddress || null,
        end_address: data.endAddress || null,
        ip_version: data.ipVersion || null,
        type: data.type || null,
        country: data.country ? String(data.country).toUpperCase() : (contacts.registrant?.country || null),
        parent_handle: data.parentHandle || null,
        rir: inferRir(serverHost, data.port43),
        org: primaryOrg || registrar.name || null,
        abuse_email: registrar.abuse_email || contacts.tech?.email || null,
        abuse_phone: registrar.abuse_phone || null,
        created: dates.created,
        updated: dates.updated,
        statuses,
        source_server: serverHost || data.port43 || 'rdap.org'
    };

    const lines = [];
    if (network.name) lines.push(`NetName: ${network.name}`);
    if (network.handle) lines.push(`NetHandle: ${network.handle}`);
    if (network.cidr) lines.push(`CIDR: ${network.cidr}`);
    if (network.start_address && network.end_address) {
        lines.push(`NetRange: ${network.start_address} - ${network.end_address}`);
    }
    if (network.type) lines.push(`NetType: ${network.type}`);
    if (network.parent_handle) lines.push(`Parent: ${network.parent_handle}`);
    if (network.rir) lines.push(`RIR: ${network.rir}`);
    if (network.org) lines.push(`Organization: ${network.org}`);
    if (network.country) lines.push(`Country: ${network.country}`);
    if (network.created) lines.push(`RegDate: ${network.created}`);
    if (network.updated) lines.push(`Updated: ${network.updated}`);
    if (network.abuse_email) lines.push(`OrgAbuseEmail: ${network.abuse_email}`);
    if (network.abuse_phone) lines.push(`OrgAbusePhone: ${network.abuse_phone}`);
    for (const st of statuses) lines.push(`Status: ${st.code}`);
    lines.push(`\n>>> Data retrieved via RDAP Protocol (${network.source_server}) <<<\n`);

    return {
        network,
        dates,
        statuses,
        source_server: network.source_server,
        formattedText: lines.join('\n')
    };
}

function normalizeAsnRdapData(data, asnNumber, serverHost) {
    const dates = computeLifecycle(extractEvents(data.events));
    const { registrar, contacts, primaryOrg } = extractEntities(data.entities);
    const statuses = parseStatusList(data.status || []);

    const start = data.startAutnum ?? asnNumber;
    const end = data.endAutnum ?? start;
    const range = start === end ? `AS${start}` : `AS${start} - AS${end}`;

    const asn = {
        number: `AS${asnNumber}`,
        handle: data.handle || `AS${asnNumber}`,
        name: data.name || null,
        org: primaryOrg || registrar.name || null,
        country: data.country ? String(data.country).toUpperCase() : (contacts.registrant?.country || null),
        rir: inferRir(serverHost, data.port43),
        start_autnum: start,
        end_autnum: end,
        range,
        type: data.type || null,
        abuse_email: registrar.abuse_email || contacts.tech?.email || null,
        abuse_phone: registrar.abuse_phone || null,
        created: dates.created,
        updated: dates.updated,
        statuses,
        source_server: serverHost || data.port43 || 'rdap.org'
    };

    const lines = [];
    lines.push(`ASNumber: ${asn.number}`);
    if (asn.name) lines.push(`ASName: ${asn.name}`);
    if (asn.handle && asn.handle !== asn.number) lines.push(`ASHandle: ${asn.handle}`);
    if (asn.range !== asn.number) lines.push(`ASRange: ${asn.range}`);
    if (asn.org) lines.push(`OrgName: ${asn.org}`);
    if (asn.rir) lines.push(`RIR: ${asn.rir}`);
    if (asn.country) lines.push(`Country: ${asn.country}`);
    if (asn.created) lines.push(`RegDate: ${asn.created}`);
    if (asn.updated) lines.push(`Updated: ${asn.updated}`);
    if (asn.abuse_email) lines.push(`OrgAbuseEmail: ${asn.abuse_email}`);
    if (asn.abuse_phone) lines.push(`OrgAbusePhone: ${asn.abuse_phone}`);
    for (const st of statuses) lines.push(`Status: ${st.code}`);
    lines.push(`\n>>> Data retrieved via RDAP Protocol (${asn.source_server}) <<<\n`);

    return {
        asn,
        dates,
        statuses,
        source_server: asn.source_server,
        formattedText: lines.join('\n')
    };
}

async function fetchRdapJson(url, timeoutMs = 8000) {
    const response = await fetch(url, {
        headers: {
            'Accept': 'application/rdap+json, application/json',
            'User-Agent': 'WiredAlter-WHOIS/1.2 (+https://whois.wiredalter.com)'
        },
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs)
    });

    let serverHost = 'rdap.org';
    try {
        serverHost = new URL(response.url).hostname.toLowerCase();
    } catch { /* ignore */ }

    if (response.status === 404) {
        // If rdap.org itself returned 404 without redirecting to a registry, the TLD/resource is not in RDAP bootstrap.
        // If an authoritative registry/RIR returned 404 after redirect, the domain/resource genuinely does not exist.
        const isBootstrapMiss = serverHost === 'rdap.org' || serverHost === 'www.rdap.org';
        const err = new Error(isBootstrapMiss ? 'RDAP_UNSUPPORTED' : 'RDAP_NOT_FOUND');
        err.code = isBootstrapMiss ? 'RDAP_UNSUPPORTED' : 'RDAP_NOT_FOUND';
        err.serverHost = serverHost;
        throw err;
    }
    if (!response.ok) {
        const err = new Error(`RDAP HTTP ${response.status}`);
        err.code = 'RDAP_HTTP_ERROR';
        err.serverHost = serverHost;
        throw err;
    }

    const data = await response.json();
    return { data, serverHost };
}

async function lookupRdap(type, lookupQuery, fetchImpl = null) {
    const useFetch = fetchImpl || fetchRdapJson;

    const resolveTargetUrl = async (kind, q) => {
        // When custom mock fetch is injected in unit tests, allow standard deterministic URL unless bootstrap is needed
        if (fetchImpl) {
            if (kind === 'domain') return `https://rdap.org/domain/${encodeURIComponent(q)}`;
            if (kind === 'ip') return `https://rdap.org/ip/${encodeURIComponent(q)}`;
            if (kind === 'asn') return `https://rdap.org/autnum/${encodeURIComponent(String(q).replace(/^AS/i, ''))}`;
        }
        const resolved = await resolveRdapUrl(kind, q);
        if (resolved.unsupported || !resolved.url) {
            const err = new Error('RDAP_UNSUPPORTED');
            err.code = 'RDAP_UNSUPPORTED';
            throw err;
        }
        return resolved.url;
    };

    if (type === 'domain') {
        const url = await resolveTargetUrl('domain', lookupQuery);
        const { data, serverHost } = await useFetch(url, 8000);
        const normalized = normalizeDomainRdapData(data, lookupQuery, serverHost);

        // Thick RDAP enrichment: follow registrar's rel="related" RDAP endpoint if thin registry
        let thickRaw = null;
        const relatedUrl = findRelatedRegistrarRdapUrl(data, serverHost);
        if (relatedUrl) {
            try {
                const { data: regData, serverHost: regHost } = await useFetch(relatedUrl, 4000);
                const secondary = normalizeDomainRdapData(regData, lookupQuery, regHost);
                mergeDomainRdap(normalized, secondary);
                normalized.thick_server = regHost;
                thickRaw = regData;
            } catch {
                // Non-fatal: keep authoritative registry RDAP data
            }
        }

        const rawText = formatDomainTextReport(normalized);
        return {
            rawText,
            source: normalized.thick_server
                ? `${normalized.source_server} + ${normalized.thick_server}`
                : normalized.source_server,
            rdapRaw: thickRaw ? { registry: data, registrar: thickRaw } : data,
            structured: {
                registrar: normalized.registrar,
                dates: normalized.dates,
                dnssec: normalized.dnssec,
                statuses: normalized.statuses,
                contacts: normalized.contacts,
                nameservers: normalized.nameservers,
                network: null,
                asn: null
            }
        };
    }

    if (type === 'ip') {
        const url = await resolveTargetUrl('ip', lookupQuery);
        const { data, serverHost } = await useFetch(url, 8000);
        const norm = normalizeIpRdapData(data, lookupQuery, serverHost);
        return {
            rawText: norm.formattedText,
            source: norm.source_server,
            rdapRaw: data,
            structured: {
                registrar: null,
                dates: norm.dates,
                dnssec: null,
                statuses: norm.statuses,
                contacts: null,
                nameservers: [],
                network: norm.network,
                asn: null
            }
        };
    }

    if (type === 'asn') {
        const cleanNum = String(lookupQuery).replace(/^AS/i, '');
        const url = await resolveTargetUrl('asn', cleanNum);
        const { data, serverHost } = await useFetch(url, 8000);
        const norm = normalizeAsnRdapData(data, cleanNum, serverHost);
        return {
            rawText: norm.formattedText,
            source: norm.source_server,
            rdapRaw: data,
            structured: {
                registrar: null,
                dates: norm.dates,
                dnssec: null,
                statuses: norm.statuses,
                contacts: null,
                nameservers: [],
                network: null,
                asn: norm.asn
            }
        };
    }

    throw new Error(`Unsupported RDAP type: ${type}`);
}

module.exports = {
    lookupRdap,
    normalizeDomainRdapData,
    normalizeIpRdapData,
    normalizeAsnRdapData,
    mergeDomainRdap,
    formatDomainTextReport,
    computeLifecycle,
    findRelatedRegistrarRdapUrl
};
