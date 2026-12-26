'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseInput, isSafePublicHttpsUrl } = require('../lib/validate');

test('parseInput extracts registrable apex domain from URLs and subdomains', () => {
    const res = parseInput('https://www.bbc.co.uk/news/technology?ref=1#top');
    assert.equal(res.valid, true);
    assert.equal(res.type, 'domain');
    assert.equal(res.registrableDomain, 'bbc.co.uk');
    assert.equal(res.lookupQuery, 'bbc.co.uk');
    assert.equal(res.dnsTarget, 'www.bbc.co.uk');
    assert.equal(res.isSubdomain, true);
});

test('parseInput handles UK gov.uk and ac.uk domains accurately', () => {
    const govRoot = parseInput('https://www.gov.uk/check');
    assert.equal(govRoot.valid, true);
    assert.equal(govRoot.registrableDomain, 'gov.uk');

    const govDept = parseInput('www.hmrc.gov.uk');
    assert.equal(govDept.valid, true);
    assert.equal(govDept.registrableDomain, 'hmrc.gov.uk');
    assert.equal(govDept.isSubdomain, true);

    const ac = parseInput('www.ox.ac.uk');
    assert.equal(ac.valid, true);
    assert.equal(ac.registrableDomain, 'ox.ac.uk');
    assert.equal(ac.isSubdomain, true);

    const bareSuffix = parseInput('co.uk');
    assert.equal(bareSuffix.valid, false);
});

test('parseInput converts Unicode IDN domains to ASCII punycode', () => {
    const idn = parseInput('münchen.de');
    assert.equal(idn.valid, true);
    assert.equal(idn.type, 'domain');
    assert.equal(idn.lookupQuery, 'xn--mnchen-3ya.de');
    assert.equal(idn.unicodeName, 'münchen.de');
    assert.equal(idn.isIdn, true);
});

test('parseInput classifies public and private/reserved IPv4 & IPv6 addresses', () => {
    const pub4 = parseInput('1.1.1.1:443');
    assert.equal(pub4.valid, true);
    assert.equal(pub4.type, 'ip');
    assert.equal(pub4.ipVersion, 4);
    assert.equal(pub4.normalized, '1.1.1.1');
    assert.equal(pub4.isReserved, false);

    const priv4 = parseInput('192.168.1.25');
    assert.equal(priv4.valid, true);
    assert.equal(priv4.isReserved, true);
    assert.equal(priv4.reservedInfo.rfc, 'RFC 1918');

    const pub6 = parseInput('[2001:4860:4860::8888]:443');
    assert.equal(pub6.valid, true);
    assert.equal(pub6.type, 'ip');
    assert.equal(pub6.ipVersion, 6);
    assert.equal(pub6.normalized, '2001:4860:4860::8888');
    assert.equal(pub6.isReserved, false);

    const loop6 = parseInput('::1');
    assert.equal(loop6.valid, true);
    assert.equal(loop6.isReserved, true);
    assert.equal(loop6.reservedInfo.category, 'Loopback');

    const ula6 = parseInput('fd12:3456:789a::1');
    assert.equal(ula6.valid, true);
    assert.equal(ula6.isReserved, true);
    assert.match(ula6.reservedInfo.category, /Unique Local/);
});

test('parseInput validates public and private ASNs', () => {
    const asn = parseInput('as15169');
    assert.equal(asn.valid, true);
    assert.equal(asn.type, 'asn');
    assert.equal(asn.normalized, 'AS15169');
    assert.equal(asn.lookupQuery, '15169');
    assert.equal(asn.isReserved, false);

    const privAsn = parseInput('64512');
    assert.equal(privAsn.valid, true);
    assert.equal(privAsn.type, 'asn');
    assert.equal(privAsn.normalized, 'AS64512');
    assert.equal(privAsn.isReserved, true);
    assert.equal(privAsn.reservedInfo.rfc, 'RFC 6996');

    const overflowAsn = parseInput('AS9999999999');
    assert.equal(overflowAsn.valid, false);
});

test('isSafePublicHttpsUrl guards thick RDAP follow-ups against SSRF', () => {
    assert.equal(isSafePublicHttpsUrl('https://rdap.markmonitor.com/rdap/domain/google.com'), true);
    assert.equal(isSafePublicHttpsUrl('http://rdap.markmonitor.com/rdap/domain/google.com'), false);
    assert.equal(isSafePublicHttpsUrl('https://127.0.0.1/rdap/domain/google.com'), false);
    assert.equal(isSafePublicHttpsUrl('https://192.168.1.1/rdap/domain/google.com'), false);
    assert.equal(isSafePublicHttpsUrl('https://[::1]/rdap/domain/google.com'), false);
    assert.equal(isSafePublicHttpsUrl('https://localhost/rdap/domain/google.com'), false);
});
