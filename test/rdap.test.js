'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { lookupRdap } = require('../lib/rdap');
const { parseLegacyWhois } = require('../lib/whois');

test('lookupRdap merges thin registry RDAP with thick registrar RDAP and parses DNSSEC/EPP', async () => {
    const thinPayload = {
        objectClassName: 'domain',
        handle: '2138514_DOMAIN_COM-VRSN',
        ldhName: 'GOOGLE.COM',
        links: [
            { rel: 'self', href: 'https://rdap.verisign.com/com/v1/domain/GOOGLE.COM' },
            { rel: 'related', href: 'https://rdap.markmonitor.com/rdap/domain/GOOGLE.COM', type: 'application/rdap+json' }
        ],
        status: ['client transfer prohibited', 'server delete prohibited'],
        entities: [
            {
                objectClassName: 'entity',
                handle: '292',
                roles: ['registrar'],
                publicIds: [{ type: 'IANA Registrar ID', identifier: '292' }],
                vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'MarkMonitor Inc.']]]
            }
        ],
        events: [
            { eventAction: 'registration', eventDate: '1997-09-15T04:00:00Z' },
            { eventAction: 'expiration', eventDate: '2028-09-14T04:00:00Z' },
            { eventAction: 'last changed', eventDate: '2019-09-09T15:39:04Z' }
        ],
        secureDNS: {
            delegationSigned: true,
            dsData: [{ keyTag: 2371, algorithm: 13, digestType: 2, digest: 'ABCDEF123456' }]
        },
        nameservers: [
            { objectClassName: 'nameserver', ldhName: 'NS1.GOOGLE.COM', ipAddresses: { v4: ['216.239.32.10'] } },
            { objectClassName: 'nameserver', ldhName: 'NS2.GOOGLE.COM' }
        ]
    };

    const thickPayload = {
        objectClassName: 'domain',
        ldhName: 'GOOGLE.COM',
        entities: [
            {
                objectClassName: 'entity',
                roles: ['registrar'],
                links: [{ rel: 'about', href: 'https://www.markmonitor.com' }],
                vcardArray: ['vcard', [['fn', {}, 'text', 'MarkMonitor Inc.']]],
                entities: [
                    {
                        objectClassName: 'entity',
                        roles: ['abuse'],
                        vcardArray: ['vcard', [
                            ['email', {}, 'text', 'abusecomplaints@markmonitor.com'],
                            ['tel', {}, 'uri', 'tel:+1.2086851750']
                        ]]
                    }
                ]
            },
            {
                objectClassName: 'entity',
                roles: ['registrant'],
                vcardArray: ['vcard', [
                    ['org', {}, 'text', 'Google LLC'],
                    ['adr', { cc: 'US' }, 'text', ['', '', '', 'Mountain View', 'CA', '', '']]
                ]]
            }
        ]
    };

    const mockFetch = async (url) => {
        if (url.includes('rdap.org/domain/')) {
            return { data: thinPayload, serverHost: 'rdap.verisign.com' };
        }
        if (url.includes('rdap.markmonitor.com')) {
            return { data: thickPayload, serverHost: 'rdap.markmonitor.com' };
        }
        throw new Error('Unexpected URL ' + url);
    };

    const res = await lookupRdap('domain', 'google.com', mockFetch);
    assert.equal(res.source, 'rdap.verisign.com + rdap.markmonitor.com');
    assert.equal(res.structured.registrar.name, 'MarkMonitor Inc.');
    assert.equal(res.structured.registrar.iana_id, '292');
    assert.equal(res.structured.registrar.url, 'https://www.markmonitor.com');
    assert.equal(res.structured.registrar.abuse_email, 'abusecomplaints@markmonitor.com');
    assert.equal(res.structured.registrar.abuse_phone, '+1.2086851750');
    assert.equal(res.structured.contacts.registrant.org, 'Google LLC');
    assert.equal(res.structured.contacts.registrant.country, 'US');
    assert.equal(res.structured.contacts.registrant.state, 'CA');
    assert.equal(res.structured.dnssec.signed, true);
    assert.equal(res.structured.dnssec.ds_records[0].algorithm_name, 'ECDSAP256SHA256');
    assert.equal(res.structured.statuses.length, 2);
    assert.equal(res.structured.statuses[0].label, 'Transfer Lock');
    assert.equal(res.structured.nameservers[0].v4[0], '216.239.32.10');
});

test('lookupRdap normalizes IP and ASN RDAP records', async () => {
    const ipPayload = {
        handle: 'NET-1-1-1-0-1',
        name: 'APNIC-LABS',
        startAddress: '1.1.1.0',
        endAddress: '1.1.1.255',
        ipVersion: 'v4',
        type: 'ASSIGNED PORTABLE',
        country: 'AU',
        cidr0_cidrs: [{ v4prefix: '1.1.1.0', length: 24 }],
        status: ['active'],
        events: [{ eventAction: 'registration', eventDate: '2011-08-11T00:00:00Z' }],
        entities: [
            {
                roles: ['abuse'],
                vcardArray: ['vcard', [['email', {}, 'text', 'helpdesk@apnic.net']]]
            }
        ]
    };

    const ipRes = await lookupRdap('ip', '1.1.1.1', async () => ({
        data: ipPayload,
        serverHost: 'rdap.apnic.net'
    }));
    assert.equal(ipRes.structured.network.cidr, '1.1.1.0/24');
    assert.equal(ipRes.structured.network.rir, 'APNIC');
    assert.equal(ipRes.structured.network.abuse_email, 'helpdesk@apnic.net');

    const asnPayload = {
        handle: 'AS15169',
        startAutnum: 15169,
        endAutnum: 15169,
        name: 'GOOGLE',
        country: 'US',
        status: ['active'],
        entities: [
            {
                roles: ['registrant'],
                vcardArray: ['vcard', [['org', {}, 'text', 'Google LLC']]]
            }
        ]
    };

    const asnRes = await lookupRdap('asn', '15169', async () => ({
        data: asnPayload,
        serverHost: 'rdap.arin.net'
    }));
    assert.equal(asnRes.structured.asn.number, 'AS15169');
    assert.equal(asnRes.structured.asn.name, 'GOOGLE');
    assert.equal(asnRes.structured.asn.org, 'Google LLC');
    assert.equal(asnRes.structured.asn.rir, 'ARIN');
});

test('parseLegacyWhois parses Jisc (.ac.uk / .gov.uk) multi-line blocks, ordinal dates, and glue IPs', () => {
    const sampleJisc = `
Domain:
\tox.ac.uk

Registered For:
\tUniversity of Oxford

Registered By:
\tJisc Services Limited

Servers:
\tdns0.ox.ac.uk\t129.67.1.190
\tauth4.dns.ox.ac.uk\t45.33.127.156
\tauth4.dns.ox.ac.uk\t2600:3c00:e000:19::1

Renewal date:
\tWednesday 26th Jul 2028

Entry updated:
\tSunday 26th April 2026

Entry created:
\tWednesday 17th September 2003
`;

    const parsed = parseLegacyWhois(sampleJisc, 'domain', 'ox.ac.uk');
    assert.equal(parsed.registrar.name, 'Jisc Services Limited');
    assert.equal(parsed.contacts.registrant.org, 'University of Oxford');
    assert.equal(parsed.dates.created, '2003-09-17');
    assert.equal(parsed.dates.expires, '2028-07-26');
    assert.deepEqual(parsed.nameservers.map(n => n.host), ['dns0.ox.ac.uk', 'auth4.dns.ox.ac.uk']);
    assert.deepEqual(parsed.nameservers[1].v4, ['45.33.127.156']);
    assert.deepEqual(parsed.nameservers[1].v6, ['2600:3c00:e000:19::1']);
});
