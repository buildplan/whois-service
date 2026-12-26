'use strict';

const { Resolver } = require('dns').promises;

const resolver = new Resolver({ timeout: 2500, tries: 1 });
resolver.setServers(['1.1.1.1', '9.9.9.9', '208.67.222.222', '8.8.8.8']);

const MAIL_PROVIDER_PATTERNS = [
    { pattern: /google\.com$|googlemail\.com$/i, name: 'Google Workspace' },
    { pattern: /protection\.outlook\.com$|mail\.eo\.outlook\.com$/i, name: 'Microsoft 365' },
    { pattern: /protonmail\.ch$|proton\.me$/i, name: 'Proton Mail' },
    { pattern: /cloudflare\.net$/i, name: 'Cloudflare Email' },
    { pattern: /messagingengine\.com$/i, name: 'Fastmail' },
    { pattern: /zoho\.(com|eu|in)$/i, name: 'Zoho Mail' },
    { pattern: /icloud\.com$/i, name: 'Apple iCloud' },
    { pattern: /mimecast\.com$/i, name: 'Mimecast' },
    { pattern: /pphosted\.com$/i, name: 'Proofpoint' },
    { pattern: /amazonses\.com$/i, name: 'Amazon SES' },
    { pattern: /migadu\.com$/i, name: 'Migadu' },
    { pattern: /yahoodns\.net$/i, name: 'Yahoo Mail' }
];

function detectMailProvider(mxRecords) {
    if (!mxRecords || mxRecords.length === 0) return null;
    for (const rec of mxRecords) {
        const exch = (rec.exchange || '').replace(/\.$/, '');
        for (const item of MAIL_PROVIDER_PATTERNS) {
            if (item.pattern.test(exch)) return item.name;
        }
    }
    return null;
}

async function getDomainDns(dnsTarget, registrableDomain) {
    const apex = registrableDomain || dnsTarget;

    const [aRes, aaaaRes, mxRes, caaRes, txtRes, dmarcRes] = await Promise.allSettled([
        resolver.resolve4(dnsTarget),
        resolver.resolve6(dnsTarget),
        resolver.resolveMx(apex),
        resolver.resolveCaa(apex),
        resolver.resolveTxt(apex),
        resolver.resolveTxt(`_dmarc.${apex}`)
    ]);

    const v4 = aRes.status === 'fulfilled' ? aRes.value : [];
    const v6 = aaaaRes.status === 'fulfilled' ? aaaaRes.value : [];

    const mx = mxRes.status === 'fulfilled'
        ? mxRes.value
            .filter(r => r && r.exchange && r.exchange !== '.')
            .sort((a, b) => a.priority - b.priority)
            .slice(0, 6)
            .map(r => ({ exchange: r.exchange.replace(/\.$/, '').toLowerCase(), priority: r.priority }))
        : [];

    const caa = caaRes.status === 'fulfilled'
        ? [...new Set(
            caaRes.value
                .map(r => r.issue || r.issuewild || null)
                .filter(Boolean)
                .map(v => String(v).split(';')[0].trim().toLowerCase())
                .filter(v => v && v !== ';' && !v.startsWith('mailto:'))
        )].slice(0, 5)
        : [];

    const apexTxt = txtRes.status === 'fulfilled'
        ? txtRes.value.map(chunks => chunks.join(''))
        : [];
    const hasSpf = apexTxt.some(t => /^v=spf1\b/i.test(t.trim()));

    const dmarcTxt = dmarcRes.status === 'fulfilled'
        ? dmarcRes.value.map(chunks => chunks.join(''))
        : [];
    const dmarcRecord = dmarcTxt.find(t => /^v=DMARC1\b/i.test(t.trim())) || null;
    const dmarcPolicyMatch = dmarcRecord ? dmarcRecord.match(/\bp=([a-z]+)/i) : null;

    return {
        target: dnsTarget,
        v4,
        v6,
        mx,
        mail_provider: detectMailProvider(mx),
        caa,
        has_spf: hasSpf,
        has_dmarc: Boolean(dmarcRecord),
        dmarc_policy: dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : null
    };
}

async function getReverseDns(ip) {
    try {
        const ptrs = await resolver.reverse(ip);
        return (ptrs || []).map(p => p.replace(/\.$/, '').toLowerCase());
    } catch {
        return [];
    }
}

async function resolveHostIpv4(hostname) {
    try {
        const ips = await resolver.resolve4(hostname);
        return ips[0] || hostname;
    } catch {
        return hostname;
    }
}

module.exports = {
    getDomainDns,
    getReverseDns,
    resolveHostIpv4
};
