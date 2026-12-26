'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { app, performLookup } = require('../server');

test('Express HTTP routes: /health, CORS, validation, reserved resources, CLI vs Browser deep links', async (t) => {
    const server = await new Promise((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    t.after(() => server.close());

    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    // 1. /health
    const healthRes = await fetch(`${base}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, 'ok');

    // 2. CORS + Reserved Private IP on /api/lookup
    const privRes = await fetch(`${base}/api/lookup/192.168.1.1`);
    assert.equal(privRes.status, 200);
    assert.equal(privRes.headers.get('access-control-allow-origin'), '*');
    const privJson = await privRes.json();
    assert.equal(privJson.type, 'ip');
    assert.equal(privJson.availability, 'reserved');
    assert.equal(privJson.reserved_info.rfc, 'RFC 1918');
    assert.ok(privJson.parsed); // backward compatibility
    assert.ok(privJson.raw.includes('RFC 1918'));

    // 3. Invalid query returns 400
    const badRes = await fetch(`${base}/api/lookup/not_a_valid_target`);
    assert.equal(badRes.status, 400);

    // 4. Browser request to /:query serves HTML SPA instead of 404
    const browserRes = await fetch(`${base}/google.com`, {
        headers: { 'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36' }
    });
    assert.equal(browserRes.status, 200);
    assert.match(browserRes.headers.get('content-type') || '', /text\/html/);
    const html = await browserRes.text();
    assert.ok(html.includes('WHOIS'));

    // 5. CLI request to /:query serves formatted text report
    const cliRes = await fetch(`${base}/192.168.1.1`, {
        headers: { 'User-Agent': 'curl/8.7.1' }
    });
    assert.equal(cliRes.status, 200);
    assert.match(cliRes.headers.get('content-type') || '', /text\/plain/);
    const cliText = await cliRes.text();
    assert.ok(cliText.includes('WiredAlter WHOIS Report: 192.168.1.1'));
    assert.ok(cliText.includes('RFC 1918'));

    // 6. Missing static asset returns 404 without triggering lookup
    const missingAsset = await fetch(`${base}/missing-icon.png`, {
        headers: { 'User-Agent': 'Mozilla/5.0' }
    });
    assert.equal(missingAsset.status, 404);
});

test('performLookup preserves backward-compatible parsed & ips fields alongside rich structured output', async () => {
    const res = await performLookup('www.example.com', {
        resolveRegistration: async () => ({
            rawData: 'Domain Name: EXAMPLE.COM',
            methodUsed: 'RDAP Protocol',
            source: 'rdap.verisign.com',
            availability: 'registered',
            rdapRaw: { ldhName: 'EXAMPLE.COM' },
            cached: false,
            cachedAt: null,
            structured: {
                registrar: { name: 'RESERVED-Internet Assigned Numbers Authority', iana_id: '376' },
                dates: { created: '1995-08-14T04:00:00Z', expires: '2027-08-13T04:00:00Z', updated: '2026-08-14T07:01:34Z', age_days: 11000, days_until_expiry: 230, expiry_status: 'healthy' },
                dnssec: { signed: true, ds_records: [] },
                statuses: [{ code: 'clientDeleteProhibited', label: 'Delete Lock', category: 'lock', description: 'Locked' }],
                contacts: { registrant: null, admin: null, tech: null, redacted: true },
                nameservers: [{ host: 'a.iana-servers.net', v4: [], v6: [] }],
                network: null,
                asn: null
            }
        }),
        getDomainDns: async () => ({
            target: 'www.example.com',
            v4: ['93.184.215.14'],
            v6: ['2606:2800:21f:cb07:6820:80da:af6b:8b2c'],
            mx: [],
            mail_provider: null,
            caa: ['digicert.com'],
            has_spf: true,
            has_dmarc: true,
            dmarc_policy: 'reject'
        })
    });

    // Legacy jq compatibility
    assert.equal(res.parsed.registrar, 'RESERVED-Internet Assigned Numbers Authority');
    assert.equal(res.parsed.expires, '2027-08-13T04:00:00Z');
    assert.deepEqual(res.parsed.nameservers, ['a.iana-servers.net']);
    assert.deepEqual(res.ips.v4, ['93.184.215.14']);

    // New enriched fields
    assert.equal(res.is_subdomain, true);
    assert.equal(res.registrable_domain, 'example.com');
    assert.equal(res.registrar.iana_id, '376');
    assert.equal(res.dnssec.signed, true);
    assert.equal(res.dns.dmarc_policy, 'reject');
});
