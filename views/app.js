'use strict';

(() => {
    // Centralized WiredAlter Suite URLs (one-line switch if deep-link params are added later)
    const SUITE_LINKS = {
        home: () => 'https://www.wiredalter.com',
        ip: () => 'https://ip.wiredalter.com',
        dns: () => 'https://dns.wiredalter.com',
        audit: () => 'https://audit.wiredalter.com'
    };

    const RECENT_STORAGE_KEY = 'wiredalter_whois_recent_v1';
    const MAX_RECENT = 5;

    let currentResult = null;
    let activeRawTab = 'text'; // 'text' | 'json'
    let clientIpAddress = null;

    // --- DOM REFERENCES ---
    const el = (id) => document.getElementById(id);

    // --- THEME MANAGEMENT (System-aware + explicit override) ---
    function getSystemScheme() {
        return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }

    function getStoredScheme() {
        try {
            const val = localStorage.getItem('color-scheme') || localStorage.getItem('theme');
            return (val === 'dark' || val === 'light') ? val : null;
        } catch {
            return null;
        }
    }

    function applyScheme(schemeOverride) {
        const effective = schemeOverride || getSystemScheme();
        const meta = document.querySelector('meta[name="color-scheme"]');
        if (meta) {
            meta.content = schemeOverride || 'light dark';
        }
        document.documentElement.classList.toggle('dark', effective === 'dark');
    }

    function toggleTheme() {
        const currentEffective = document.documentElement.classList.contains('dark') ? 'dark' : 'light';
        const target = currentEffective === 'dark' ? 'light' : 'dark';
        const sys = getSystemScheme();

        try {
            localStorage.removeItem('theme');
            if (target === sys) {
                // Target matches OS default -> revert to following system preference
                localStorage.removeItem('color-scheme');
                applyScheme(null);
            } else {
                localStorage.setItem('color-scheme', target);
                applyScheme(target);
            }
        } catch {
            applyScheme(target);
        }
    }

    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
        if (!getStoredScheme()) applyScheme(null);
    });

    window.addEventListener('storage', (e) => {
        if (e.key === 'color-scheme' || e.key === 'theme') {
            applyScheme(getStoredScheme());
        } else if (e.key === RECENT_STORAGE_KEY) {
            renderRecentSearches();
        }
    });

    // --- UTILITIES ---
    let toastTimer = null;
    function showToast(message) {
        const toast = el('toast');
        if (!toast) return;
        toast.textContent = message;
        toast.classList.add('show');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toast.classList.remove('show'), 2600);
    }

    async function copyToClipboard(text, label = 'Copied to clipboard!') {
        if (!text) return;
        try {
            await navigator.clipboard.writeText(text);
            showToast(label);
        } catch {
            showToast('Unable to copy');
        }
    }

    function getFlagEmoji(countryCode) {
        if (!countryCode || typeof countryCode !== 'string' || countryCode.length !== 2) return '';
        if (!/^[A-Za-z]{2}$/.test(countryCode)) return '';
        const codePoints = countryCode.toUpperCase().split('').map(c => 127397 + c.charCodeAt(0));
        return String.fromCodePoint(...codePoints);
    }

    function formatShortDate(isoStr) {
        if (!isoStr) return null;
        const ms = Date.parse(isoStr);
        if (Number.isNaN(ms)) return isoStr;
        try {
            return new Intl.DateTimeFormat(undefined, {
                year: 'numeric',
                month: 'short',
                day: 'numeric'
            }).format(new Date(ms));
        } catch {
            return isoStr.slice(0, 10);
        }
    }

    function formatDomainAge(ageDays) {
        if (typeof ageDays !== 'number' || ageDays < 0) return null;
        const years = Math.floor(ageDays / 365.25);
        const months = Math.floor((ageDays % 365.25) / 30.44);
        const days = Math.floor(ageDays % 30.44);

        if (typeof Intl !== 'undefined' && typeof Intl.DurationFormat === 'function') {
            try {
                const df = new Intl.DurationFormat(undefined, { style: 'short' });
                if (years > 0) return `${df.format({ years, months })} old`;
                if (months > 0) return `${df.format({ months, days })} old`;
                return `${df.format({ days: Math.max(1, ageDays) })} old`;
            } catch { /* fallback below */ }
        }

        if (years > 0) return months > 0 ? `${years}y ${months}m old` : `${years}y old`;
        if (months > 0) return `${months}m ${days}d old`;
        return `${ageDays}d old`;
    }

    function formatRelativeFromNow(isoStr) {
        if (!isoStr) return null;
        const ms = Date.parse(isoStr);
        if (Number.isNaN(ms)) return null;
        const diffDays = Math.round((ms - Date.now()) / 86400000);
        const absDays = Math.abs(diffDays);

        try {
            const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
            if (absDays >= 365) return rtf.format(Math.round(diffDays / 365.25), 'year');
            if (absDays >= 30) return rtf.format(Math.round(diffDays / 30.44), 'month');
            return rtf.format(diffDays, 'day');
        } catch {
            return `${absDays}d ${diffDays < 0 ? 'ago' : 'from now'}`;
        }
    }

    function cleanUserQuery(raw) {
        let q = String(raw || '').trim();
        if (!q) return '';
        q = q.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^\/\//, '');
        q = q.split(/[/?#]/)[0];
        if (q.includes('@')) q = q.split('@').pop();
        const bracket = q.match(/^\[([^\]]+)\](?::\d+)?$/);
        if (bracket) q = bracket[1];
        else if (/^[^:]+:\d+$/.test(q)) q = q.replace(/:\d+$/, '');
        return q.replace(/\.+$/, '').trim();
    }

    // --- LOCAL RECENT SEARCHES (Browser-only localStorage) ---
    function loadRecentSearches() {
        try {
            const parsed = JSON.parse(localStorage.getItem(RECENT_STORAGE_KEY) || '[]');
            return Array.isArray(parsed) ? parsed.filter(x => typeof x === 'string' && x.trim()).slice(0, MAX_RECENT) : [];
        } catch {
            return [];
        }
    }

    function saveRecentSearch(query) {
        if (!query) return;
        try {
            const norm = query.trim();
            const existing = loadRecentSearches().filter(item => item.toLowerCase() !== norm.toLowerCase());
            existing.unshift(norm);
            localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(existing.slice(0, MAX_RECENT)));
            renderRecentSearches();
        } catch { /* ignore private browsing quota errors */ }
    }

    function clearRecentSearches() {
        try {
            localStorage.removeItem(RECENT_STORAGE_KEY);
        } catch { /* ignore */ }
        renderRecentSearches();
        showToast('Cleared local search history');
    }

    function renderRecentSearches() {
        const wrap = el('recent-searches-wrap');
        const list = el('recent-searches-list');
        if (!wrap || !list) return;

        const items = loadRecentSearches();
        list.replaceChildren();

        if (items.length === 0) {
            wrap.classList.add('hidden');
            return;
        }

        for (const item of items) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'px-2.5 py-1 rounded-md text-xs font-mono bg-slate-200/70 dark:bg-slate-800/70 text-slate-700 dark:text-slate-300 hover:bg-blue-100 dark:hover:bg-blue-900/40 hover:text-blue-700 dark:hover:text-blue-300 border border-slate-300/60 dark:border-slate-700/60 transition-colors max-w-[165px] sm:max-w-[210px] truncate';
            btn.textContent = item;
            btn.title = `Lookup ${item}`;
            btn.addEventListener('click', () => triggerLookup(item));
            list.appendChild(btn);
        }

        wrap.classList.remove('hidden');
    }

    // --- PLACEHOLDER TYPEWRITER ---
    function startPlaceholderAnimation(userIp) {
        const input = el('queryInput');
        if (!input) return;
        const phrases = [
            'Lookup a Domain: e.g. wiredalter.com',
            'Lookup a UK Domain: e.g. bbc.co.uk',
            'Search an ASN: e.g. AS15169'
        ];
        if (userIp) {
            const displayIp = userIp.length > 38 ? 'your IPv6 address' : userIp;
            phrases.unshift(`Try your IP: ${displayIp}`);
        } else {
            phrases.unshift('Lookup an IP: e.g. 1.1.1.1');
        }

        let phraseIndex = 0;
        let charIndex = 0;
        let isDeleting = false;

        function typeLoop() {
            if (input.value || document.activeElement === input) {
                if (input.placeholder.length < 12) input.placeholder = 'domain.com, IP, or AS15169';
                setTimeout(typeLoop, 2000);
                return;
            }
            const currentPhrase = phrases[phraseIndex];
            input.placeholder = currentPhrase.substring(0, charIndex);
            let speed = isDeleting ? 24 : 48;
            if (isDeleting) charIndex--;
            else charIndex++;

            if (!isDeleting && charIndex === currentPhrase.length + 1) {
                speed = 2000;
                isDeleting = true;
            } else if (isDeleting && charIndex === 0) {
                isDeleting = false;
                phraseIndex = (phraseIndex + 1) % phrases.length;
                speed = 450;
            }
            setTimeout(typeLoop, speed);
        }
        typeLoop();
    }

    // --- DYNAMIC CLI COMMANDS ---
    function updateCliSnippets(query) {
        const q = query || 'google.com';
        const origin = window.location.origin.includes('localhost') || window.location.origin.includes('127.0.0.1')
            ? 'https://whois.wiredalter.com'
            : window.location.origin;

        const cmd1 = el('cmd1');
        const cmd2 = el('cmd2');
        if (cmd1) cmd1.textContent = `$ curl ${origin}/${q}`;
        if (cmd2) cmd2.textContent = `$ curl ${origin}/api/lookup/${q}`;
    }

    // --- STATUS PILLS RENDERER (Accessible Click-to-Inspect) ---
    function renderStatusBadges(statuses, containerEl, detailBoxEl) {
        containerEl.replaceChildren();
        if (detailBoxEl) {
            detailBoxEl.classList.add('hidden');
            detailBoxEl.textContent = '';
        }

        if (!Array.isArray(statuses) || statuses.length === 0) {
            const none = document.createElement('span');
            none.className = 'text-xs text-slate-500 dark:text-slate-400 italic';
            none.textContent = 'No status flags reported';
            containerEl.appendChild(none);
            return;
        }

        const palette = {
            lock: 'bg-blue-100/80 dark:bg-blue-950/60 text-blue-700 dark:text-blue-300 border-blue-200 dark:border-blue-800/70 hover:bg-blue-200/70 dark:hover:bg-blue-900/60',
            active: 'bg-emerald-100/80 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70 hover:bg-emerald-200/70 dark:hover:bg-emerald-900/60',
            warning: 'bg-amber-100/80 dark:bg-amber-950/60 text-amber-800 dark:text-amber-300 border-amber-300 dark:border-amber-800/70 hover:bg-amber-200/70 dark:hover:bg-amber-900/60',
            danger: 'bg-red-100/80 dark:bg-red-950/60 text-red-700 dark:text-red-300 border-red-200 dark:border-red-800/70 hover:bg-red-200/70 dark:hover:bg-red-900/60',
            info: 'bg-slate-200/80 dark:bg-slate-800/80 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700 hover:bg-slate-300/70 dark:hover:bg-slate-700/80'
        };

        const iconFor = (cat) => {
            if (cat === 'lock') return '🔒 ';
            if (cat === 'active') return '✓ ';
            if (cat === 'danger' || cat === 'warning') return '⚠ ';
            return '• ';
        };

        let activeCode = null;

        for (const st of statuses) {
            const btn = document.createElement('button');
            btn.type = 'button';
            const cls = palette[st.category] || palette.info;
            btn.className = `inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-semibold border transition-colors text-left ${cls}`;
            btn.textContent = `${iconFor(st.category)}${st.label}`;
            btn.setAttribute('aria-expanded', 'false');

            if (detailBoxEl) {
                btn.addEventListener('click', () => {
                    if (activeCode === st.code && !detailBoxEl.classList.contains('hidden')) {
                        detailBoxEl.classList.add('hidden');
                        btn.setAttribute('aria-expanded', 'false');
                        activeCode = null;
                        return;
                    }
                    activeCode = st.code;
                    for (const sibling of containerEl.querySelectorAll('button')) {
                        sibling.setAttribute('aria-expanded', 'false');
                    }
                    btn.setAttribute('aria-expanded', 'true');

                    detailBoxEl.replaceChildren();
                    const codeSpan = document.createElement('span');
                    codeSpan.className = 'font-mono font-bold text-slate-900 dark:text-white mr-1.5';
                    codeSpan.textContent = `${st.code}:`;
                    const descSpan = document.createElement('span');
                    descSpan.textContent = st.description || st.label;
                    detailBoxEl.append(codeSpan, descSpan);
                    detailBoxEl.classList.remove('hidden');
                });
            }

            containerEl.appendChild(btn);
        }
    }

    // --- HELPER: KV ROW BUILDER ---
    function createKvRow(label, value, { mono = false, copyValue = null, linkHref = null, onClickLookup = null } = {}) {
        const row = document.createElement('div');
        row.className = 'flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 py-2.5 border-b border-slate-200/70 dark:border-slate-700/40 min-w-0';

        const dt = document.createElement('span');
        dt.className = 'text-xs font-medium text-slate-500 dark:text-slate-400 shrink-0';
        dt.textContent = label;

        const ddWrap = document.createElement('div');
        ddWrap.className = 'flex items-center gap-2 min-w-0 sm:justify-end';

        if (linkHref) {
            const a = document.createElement('a');
            a.href = linkHref;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            a.className = `${mono ? 'font-mono' : ''} text-sm text-blue-600 dark:text-blue-400 hover:underline truncate`;
            a.textContent = value;
            ddWrap.appendChild(a);
        } else if (onClickLookup) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = `${mono ? 'font-mono' : ''} text-sm text-blue-600 dark:text-blue-400 hover:underline truncate text-left`;
            btn.textContent = value;
            btn.addEventListener('click', () => triggerLookup(onClickLookup));
            ddWrap.appendChild(btn);
        } else {
            const dd = document.createElement('span');
            dd.className = `${mono ? 'font-mono' : 'font-medium'} text-sm text-slate-800 dark:text-slate-100 break-all sm:text-right`;
            dd.textContent = value;
            ddWrap.appendChild(dd);
        }

        if (copyValue) {
            const cBtn = document.createElement('button');
            cBtn.type = 'button';
            cBtn.className = 'text-[11px] font-bold uppercase tracking-wider px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400 shrink-0 transition-colors';
            cBtn.textContent = 'Copy';
            cBtn.addEventListener('click', () => copyToClipboard(copyValue, `${label} copied!`));
            ddWrap.appendChild(cBtn);
        }

        row.append(dt, ddWrap);
        return row;
    }

    // --- RENDER RESULT HEADER BANNER ---
    function renderSummaryBanner(data) {
        const titleEl = el('res-target-title');
        const subBadgeEl = el('res-target-sub');
        const availBadgeEl = el('res-avail-badge');
        const protoBadgeEl = el('res-proto-badge');
        const latencyBadgeEl = el('res-latency-badge');
        const subdomainBanner = el('res-subdomain-notice');
        const suiteLinksWrap = el('res-suite-links');

        const displayTarget = data.type === 'domain' && data.is_idn && data.unicode_name
            ? `${data.unicode_name} (${data.registrable_domain || data.normalized})`
            : (data.registrable_domain && data.type === 'domain' ? data.registrable_domain : data.normalized);

        titleEl.textContent = displayTarget;
        subBadgeEl.textContent = data.type.toUpperCase();

        // Availability pill
        if (data.availability === 'available') {
            availBadgeEl.textContent = 'Unregistered / Available';
            availBadgeEl.className = 'px-2.5 py-0.5 rounded-full text-xs font-bold bg-sky-100 dark:bg-sky-950/70 text-sky-700 dark:text-sky-300 border border-sky-300 dark:border-sky-800';
        } else if (data.availability === 'reserved') {
            availBadgeEl.textContent = data.reserved_info?.category || 'Reserved';
            availBadgeEl.className = 'px-2.5 py-0.5 rounded-full text-xs font-bold bg-indigo-100 dark:bg-indigo-950/70 text-indigo-700 dark:text-indigo-300 border border-indigo-300 dark:border-indigo-800';
        } else {
            availBadgeEl.textContent = 'Active Record';
            availBadgeEl.className = 'px-2.5 py-0.5 rounded-full text-xs font-bold bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800';
        }

        const sourceLabel = data.source ? `${data.method} · ${data.source}` : data.method;
        protoBadgeEl.textContent = sourceLabel;
        latencyBadgeEl.textContent = data.cached ? `${data.latency_ms}ms · Cached` : `${data.latency_ms}ms`;

        // Subdomain notice
        if (data.is_subdomain && data.registrable_domain) {
            subdomainBanner.textContent = `Searched hostname "${data.normalized}" — showing registration record for registrable domain "${data.registrable_domain}" (DNS resolved for "${data.normalized}").`;
            subdomainBanner.classList.remove('hidden');
        } else {
            subdomainBanner.classList.add('hidden');
        }

        // Cross-suite action links
        suiteLinksWrap.replaceChildren();
        const addSuiteLink = (label, href) => {
            const a = document.createElement('a');
            a.href = href;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            a.className = 'inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-slate-200/70 dark:bg-slate-800/80 text-slate-700 dark:text-slate-200 hover:bg-blue-600 hover:text-white dark:hover:bg-blue-600 border border-slate-300/60 dark:border-slate-700 transition-colors';
            a.textContent = `${label} ↗`;
            suiteLinksWrap.appendChild(a);
        };

        if (data.type === 'domain') {
            addSuiteLink('DNS Tool', SUITE_LINKS.dns());
            addSuiteLink('Web Audit', SUITE_LINKS.audit());
        } else if (data.type === 'ip') {
            addSuiteLink('IP Intel', SUITE_LINKS.ip());
        } else {
            addSuiteLink('IP Intel', SUITE_LINKS.ip());
        }
    }

    // --- RENDER SPECIAL / UNREGISTERED STATES ---
    function renderSpecialNotice(data) {
        const box = el('special-state-card');
        const heading = el('special-state-heading');
        const body = el('special-state-body');

        if (data.availability === 'available') {
            heading.textContent = `"${data.registrable_domain || data.normalized}" appears to be unregistered`;
            body.textContent = data.source
                ? `The authoritative registry (${data.source}) returned no active registration record for this domain.`
                : 'No active registration record was found in RDAP or WHOIS registries.';
            box.classList.remove('hidden');
            return true;
        }

        if (data.availability === 'reserved' && data.reserved_info) {
            heading.textContent = `${data.reserved_info.category} (${data.reserved_info.rfc})`;
            body.textContent = data.reserved_info.summary;
            box.classList.remove('hidden');
            return true;
        }

        box.classList.add('hidden');
        return false;
    }

    // --- RENDER DOMAIN VIEW ---
    function renderDomainView(data) {
        el('domain-view').classList.remove('hidden');

        // 1. Top 4 Summary Cards
        const regName = data.registrar?.name || data.parsed?.registrar || 'Not Disclosed';
        el('res-registrar').textContent = regName;
        const regSub = el('res-registrar-sub');
        if (data.registrar?.iana_id) {
            regSub.textContent = `IANA ID #${data.registrar.iana_id}`;
        } else if (data.source) {
            regSub.textContent = data.source;
        } else {
            regSub.textContent = '';
        }

        const createdIso = data.dates?.created || data.parsed?.created;
        el('res-created').textContent = formatShortDate(createdIso) || 'Not Listed';
        el('res-created').title = createdIso || '';
        el('res-created-sub').textContent = formatDomainAge(data.dates?.age_days) || (createdIso ? createdIso.slice(0, 10) : '');

        const expiresIso = data.dates?.expires || data.parsed?.expires;
        el('res-expires').textContent = formatShortDate(expiresIso) || 'Not Listed';
        el('res-expires').title = expiresIso || '';

        const expBadge = el('res-expires-badge');
        const daysLeft = data.dates?.days_until_expiry;
        const expStatus = data.dates?.expiry_status;
        if (typeof daysLeft === 'number') {
            expBadge.classList.remove('hidden');
            if (expStatus === 'expired') {
                expBadge.textContent = `Expired ${Math.abs(daysLeft)}d ago`;
                expBadge.className = 'inline-block mt-1 px-2 py-0.5 rounded text-[11px] font-bold bg-red-100 dark:bg-red-950/80 text-red-700 dark:text-red-300 border border-red-300 dark:border-red-800';
            } else if (expStatus === 'critical' || expStatus === 'expiring_soon') {
                expBadge.textContent = `${daysLeft} days left`;
                expBadge.className = 'inline-block mt-1 px-2 py-0.5 rounded text-[11px] font-bold bg-amber-100 dark:bg-amber-950/80 text-amber-800 dark:text-amber-300 border border-amber-300 dark:border-amber-800';
            } else {
                expBadge.textContent = `${daysLeft.toLocaleString()} days left`;
                expBadge.className = 'inline-block mt-1 px-2 py-0.5 rounded text-[11px] font-bold bg-emerald-100 dark:bg-emerald-950/80 text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800';
            }
        } else {
            expBadge.classList.add('hidden');
        }

        const updatedIso = data.dates?.updated || data.parsed?.updated;
        el('res-updated').textContent = formatShortDate(updatedIso) || 'Not Listed';
        el('res-updated').title = updatedIso || '';
        el('res-updated-sub').textContent = formatRelativeFromNow(updatedIso) || '';

        // 2. Security: DNSSEC & EPP Statuses
        const dnssecBadge = el('res-dnssec-badge');
        const dsDetails = el('res-ds-details');
        const dsList = el('res-ds-list');
        dsList.replaceChildren();
        dsDetails.open = false;

        if (data.dnssec && data.dnssec.signed === true) {
            dnssecBadge.textContent = '✓ Signed (DNSSEC Enabled)';
            dnssecBadge.className = 'px-2.5 py-1 rounded-lg text-xs font-bold bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800';
            if (Array.isArray(data.dnssec.ds_records) && data.dnssec.ds_records.length > 0) {
                el('res-ds-summary').textContent = `Inspect DS Records (${data.dnssec.ds_records.length})`;
                for (const ds of data.dnssec.ds_records) {
                    const card = document.createElement('div');
                    card.className = 'p-2.5 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-700/60 text-xs font-mono space-y-1';
                    const meta = document.createElement('div');
                    meta.className = 'text-slate-700 dark:text-slate-300 font-semibold';
                    meta.textContent = `KeyTag: ${ds.key_tag ?? 'N/A'} · Alg: ${ds.algorithm_name || ds.algorithm || 'N/A'} · Digest: ${ds.digest_type_name || ds.digest_type || 'N/A'}`;
                    card.appendChild(meta);
                    if (ds.digest) {
                        const dig = document.createElement('div');
                        dig.className = 'text-[11px] text-slate-500 dark:text-slate-400 break-all';
                        dig.textContent = ds.digest;
                        card.appendChild(dig);
                    }
                    dsList.appendChild(card);
                }
                dsDetails.classList.remove('hidden');
            } else {
                dsDetails.classList.add('hidden');
            }
        } else if (data.dnssec && data.dnssec.signed === false) {
            dnssecBadge.textContent = 'Unsigned';
            dnssecBadge.className = 'px-2.5 py-1 rounded-lg text-xs font-bold bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-300 dark:border-slate-700';
            dsDetails.classList.add('hidden');
        } else {
            dnssecBadge.textContent = 'Not Reported';
            dnssecBadge.className = 'px-2.5 py-1 rounded-lg text-xs font-bold bg-slate-200/70 dark:bg-slate-800/70 text-slate-500 dark:text-slate-400 border border-slate-300/60 dark:border-slate-700/60';
            dsDetails.classList.add('hidden');
        }

        renderStatusBadges(data.statuses, el('res-domain-statuses'), el('res-status-detail'));

        // 3. Registry, Abuse & Registrant Metadata Card
        const metaList = el('res-registrar-meta');
        metaList.replaceChildren();

        if (data.registrar?.registry_id) {
            metaList.appendChild(createKvRow('Registry Domain ID', data.registrar.registry_id, { mono: true, copyValue: data.registrar.registry_id }));
        }
        if (data.registrar?.url) {
            metaList.appendChild(createKvRow('Registrar Website', data.registrar.url.replace(/^https?:\/\//i, '').replace(/\/$/, ''), { linkHref: data.registrar.url }));
        }
        if (data.registrar?.abuse_email) {
            metaList.appendChild(createKvRow('Abuse Email', data.registrar.abuse_email, { mono: true, copyValue: data.registrar.abuse_email }));
        }
        if (data.registrar?.abuse_phone) {
            metaList.appendChild(createKvRow('Abuse Phone', data.registrar.abuse_phone, { mono: true, copyValue: data.registrar.abuse_phone }));
        }
        if (data.registrar?.reseller) {
            metaList.appendChild(createKvRow('Reseller', data.registrar.reseller));
        }
        if (data.dates?.transferred) {
            metaList.appendChild(createKvRow('Last Transfer', formatShortDate(data.dates.transferred)));
        }

        const regContact = data.contacts?.registrant;
        if (regContact && (regContact.org || regContact.name || regContact.country)) {
            if (regContact.org || regContact.name) {
                metaList.appendChild(createKvRow('Registrant', regContact.org || regContact.name));
            }
            const locParts = [regContact.state, regContact.country].filter(Boolean);
            if (locParts.length > 0) {
                const flag = regContact.country ? ` ${getFlagEmoji(regContact.country)}` : '';
                metaList.appendChild(createKvRow('Registrant Jurisdiction', `${locParts.join(', ')}${flag}`));
            }
        } else if (data.contacts?.redacted) {
            metaList.appendChild(createKvRow('Registrant Contacts', '🛡️ Redacted for Privacy / GDPR'));
        }

        const contactUri = regContact?.contact_uri || data.contacts?.admin?.contact_uri || data.contacts?.tech?.contact_uri;
        if (contactUri && /^https:\/\//i.test(contactUri)) {
            metaList.appendChild(createKvRow('Contact Domain Holder', 'Official Registrar Contact Form', { linkHref: contactUri }));
        }

        if (metaList.children.length === 0) {
            metaList.appendChild(createKvRow('Registry Metadata', data.source || data.method));
        }

        // 4. Nameservers
        const nsContainer = el('nameservers-container');
        const nsList = el('res-nameservers');
        nsList.replaceChildren();

        const nsItems = (Array.isArray(data.nameserver_details) && data.nameserver_details.length > 0)
            ? data.nameserver_details
            : (data.parsed?.nameservers || []).map(host => ({ host, v4: [], v6: [] }));

        if (nsItems.length > 0) {
            nsContainer.classList.remove('hidden');
            el('res-ns-count').textContent = `${nsItems.length}`;
            for (const ns of nsItems) {
                const row = document.createElement('div');
                row.className = 'flex items-center justify-between gap-2 bg-slate-100/90 dark:bg-slate-800/60 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700/60 min-w-0';

                const left = document.createElement('div');
                left.className = 'min-w-0';

                const hostDiv = document.createElement('div');
                hostDiv.className = 'font-mono text-sm text-slate-800 dark:text-slate-200 truncate';
                hostDiv.textContent = ns.host;
                left.appendChild(hostDiv);

                const glue = [...(ns.v4 || []), ...(ns.v6 || [])];
                if (glue.length > 0) {
                    const glueDiv = document.createElement('div');
                    glueDiv.className = 'font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5';
                    glueDiv.textContent = `Glue: ${glue.join(', ')}`;
                    left.appendChild(glueDiv);
                }

                const copyBtn = document.createElement('button');
                copyBtn.type = 'button';
                copyBtn.className = 'text-[11px] font-bold uppercase text-slate-500 hover:text-blue-600 dark:hover:text-blue-400 shrink-0 px-1.5 py-0.5 rounded transition-colors';
                copyBtn.textContent = 'Copy';
                copyBtn.addEventListener('click', () => copyToClipboard(ns.host, 'Nameserver copied!'));

                row.append(left, copyBtn);
                nsList.appendChild(row);
            }
        } else {
            nsContainer.classList.add('hidden');
        }

        // 5. Resolved IPs & DNS Health Strip
        const dnsContainer = el('dns-container');
        const ipv4Section = el('ipv4-section');
        const ipv6Section = el('ipv6-section');
        const ipv4List = el('ipv4-list');
        const ipv6List = el('ipv6-list');
        const dnsHealthStrip = el('dns-health-strip');

        ipv4List.replaceChildren();
        ipv6List.replaceChildren();
        dnsHealthStrip.replaceChildren();
        ipv4Section.classList.add('hidden');
        ipv6Section.classList.add('hidden');

        const v4s = data.dns?.v4 || data.ips?.v4 || [];
        const v6s = data.dns?.v6 || data.ips?.v6 || [];
        const mxList = data.dns?.mx || [];
        const caaList = data.dns?.caa || [];

        const makeIpChip = (ip, isV6) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = `inline-flex items-center gap-1.5 font-mono ${isV6 ? 'text-xs break-all text-left' : 'text-sm'} text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800/70 hover:bg-blue-100 dark:hover:bg-blue-900/40 hover:text-blue-700 dark:hover:text-blue-300 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700/60 transition-colors`;
            btn.textContent = ip;
            btn.title = `Inspect ${ip} in WHOIS`;
            btn.addEventListener('click', () => triggerLookup(ip));
            return btn;
        };

        if (v4s.length > 0) {
            ipv4Section.classList.remove('hidden');
            v4s.forEach(ip => ipv4List.appendChild(makeIpChip(ip, false)));
        }
        if (v6s.length > 0) {
            ipv6Section.classList.remove('hidden');
            v6s.forEach(ip => ipv6List.appendChild(makeIpChip(ip, true)));
        }

        // Mail / SPF / DMARC / CAA health pills
        const addHealthPill = (text, ok) => {
            const pill = document.createElement('span');
            pill.className = ok
                ? 'px-2.5 py-1 rounded-md text-xs font-medium bg-emerald-100/70 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800/60'
                : 'px-2.5 py-1 rounded-md text-xs font-medium bg-slate-200/70 dark:bg-slate-800/70 text-slate-600 dark:text-slate-400 border border-slate-300/60 dark:border-slate-700/60';
            pill.textContent = text;
            dnsHealthStrip.appendChild(pill);
        };

        if (data.dns) {
            if (mxList.length > 0) {
                const label = data.dns.mail_provider
                    ? `Mail: ${data.dns.mail_provider}`
                    : `MX: ${mxList[0].exchange}`;
                addHealthPill(label, true);
            }
            addHealthPill(data.dns.has_spf ? 'SPF ✓' : 'No SPF', Boolean(data.dns.has_spf));
            addHealthPill(
                data.dns.has_dmarc
                    ? `DMARC ✓${data.dns.dmarc_policy ? ` (${data.dns.dmarc_policy})` : ''}`
                    : 'No DMARC',
                Boolean(data.dns.has_dmarc)
            );
            if (caaList.length > 0) {
                addHealthPill(`CAA: ${caaList.slice(0, 2).join(', ')}`, true);
            }
        }

        if (v4s.length > 0 || v6s.length > 0 || dnsHealthStrip.children.length > 0) {
            dnsContainer.classList.remove('hidden');
        } else {
            dnsContainer.classList.add('hidden');
        }
    }

    // --- RENDER IP VIEW ---
    function renderIpView(data) {
        el('ip-view').classList.remove('hidden');

        const ipIntelCard = el('ip-intelligence');
        if (data.ip_info) {
            ipIntelCard.classList.remove('hidden');
            const info = data.ip_info;
            el('ip-org').textContent = info.org || 'N/A';

            const asnWrap = el('ip-asn-wrap');
            asnWrap.replaceChildren();
            if (info.asn) {
                const asnBtn = document.createElement('button');
                asnBtn.type = 'button';
                asnBtn.className = 'mt-1 inline-flex items-center gap-1 px-2 py-0.5 rounded bg-purple-100 dark:bg-purple-950/60 text-purple-700 dark:text-purple-300 border border-purple-200 dark:border-purple-800/70 text-xs font-mono hover:bg-purple-200 dark:hover:bg-purple-900/70 transition-colors';
                const asnToken = String(info.asn).split(/\s+/)[0];
                asnBtn.textContent = `${info.asn} →`;
                asnBtn.title = `Lookup ${asnToken}`;
                asnBtn.addEventListener('click', () => triggerLookup(asnToken));
                asnWrap.appendChild(asnBtn);
            }

            const locParts = [info.city, info.region, info.country].filter(x => x && x !== 'N/A');
            const uniqueLoc = [...new Set(locParts)].join(', ') || 'Unknown';
            el('ip-loc').textContent = info.timezone ? `${uniqueLoc} (UTC${info.timezone})` : uniqueLoc;
            const cc = info.country_code || (info.country && info.country.length === 2 ? info.country : '');
            el('ip-flag').textContent = getFlagEmoji(cc);

            const badge = el('ip-badge');
            if (info.is_proxy) {
                const proxyLabel = info.proxy_type || 'Proxy / VPN';
                const isLowRiskCloud = /low confidence|cloud|hosting|cdn/i.test(proxyLabel) || /^low\b/i.test(info.threat || '');
                if (isLowRiskCloud) {
                    badge.textContent = `☁ ${info.usage_type || proxyLabel}`;
                    badge.className = 'inline-block px-2.5 py-0.5 rounded text-xs font-bold bg-sky-100 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300 border border-sky-200 dark:border-sky-800';
                } else {
                    badge.textContent = `⚠ ${proxyLabel}`;
                    badge.className = 'inline-block px-2.5 py-0.5 rounded text-xs font-bold bg-red-100 dark:bg-red-900/40 text-red-600 dark:text-red-400 border border-red-200 dark:border-red-800';
                }
            } else {
                badge.textContent = `✓ ${info.usage_type || 'Clean Network'}`;
                badge.className = 'inline-block px-2.5 py-0.5 rounded text-xs font-bold bg-emerald-100 dark:bg-emerald-900/40 text-emerald-600 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800';
            }

            const ptrRow = el('ip-ptr-row');
            const ptrVal = el('ip-ptr');
            const ptrs = data.dns?.ptr || [];
            if (ptrs.length > 0) {
                ptrVal.textContent = ptrs.join(', ');
                ptrRow.classList.remove('hidden');
            } else {
                ptrRow.classList.add('hidden');
            }
        } else {
            ipIntelCard.classList.add('hidden');
        }

        // RDAP / RIR Network Allocation Card
        const netCard = el('ip-network-card');
        const netRows = el('ip-network-rows');
        netRows.replaceChildren();

        const net = data.network;
        if (net) {
            netCard.classList.remove('hidden');
            el('ip-rir-badge').textContent = net.rir || 'RIR';

            if (net.name) netRows.appendChild(createKvRow('Network Name', net.name, { mono: true }));
            if (net.cidr) netRows.appendChild(createKvRow('CIDR Prefix', net.cidr, { mono: true, copyValue: net.cidr }));
            if (net.start_address && net.end_address) {
                netRows.appendChild(createKvRow('Address Range', `${net.start_address} – ${net.end_address}`, { mono: true }));
            }
            if (net.org) netRows.appendChild(createKvRow('Organization', net.org));
            if (net.handle) netRows.appendChild(createKvRow('Registry Handle', net.handle, { mono: true, copyValue: net.handle }));
            if (net.parent_handle) netRows.appendChild(createKvRow('Parent Handle', net.parent_handle, { mono: true }));
            if (net.type) netRows.appendChild(createKvRow('Allocation Type', net.type));
            if (net.country) {
                netRows.appendChild(createKvRow('Registered Country', `${net.country} ${getFlagEmoji(net.country)}`));
            }
            if (net.abuse_email) {
                netRows.appendChild(createKvRow('Abuse Contact', net.abuse_email, { mono: true, copyValue: net.abuse_email }));
            }
            if (net.abuse_phone) {
                netRows.appendChild(createKvRow('Abuse Phone', net.abuse_phone, { mono: true, copyValue: net.abuse_phone }));
            }
            if (net.created) netRows.appendChild(createKvRow('Allocated / Created', formatShortDate(net.created)));
            if (net.updated) netRows.appendChild(createKvRow('Last Updated', formatShortDate(net.updated)));

            renderStatusBadges(data.statuses, el('res-ip-statuses'), el('res-ip-status-detail'));
        } else {
            netCard.classList.add('hidden');
        }
    }

    // --- RENDER ASN VIEW ---
    function renderAsnView(data) {
        el('asn-view').classList.remove('hidden');
        const asnRows = el('asn-rows');
        asnRows.replaceChildren();

        const asn = data.asn || { number: data.normalized };
        el('asn-title-number').textContent = asn.number || data.normalized;
        el('asn-title-name').textContent = asn.name || asn.org || 'Autonomous System';
        el('asn-rir-badge').textContent = asn.rir || 'RIR';

        if (asn.org) asnRows.appendChild(createKvRow('Organization', asn.org));
        if (asn.name) asnRows.appendChild(createKvRow('AS Name', asn.name, { mono: true }));
        if (asn.range) asnRows.appendChild(createKvRow('AS Range', asn.range, { mono: true }));
        if (asn.country) {
            asnRows.appendChild(createKvRow('Country', `${asn.country} ${getFlagEmoji(asn.country)}`));
        }
        if (asn.abuse_email) {
            asnRows.appendChild(createKvRow('Abuse Contact', asn.abuse_email, { mono: true, copyValue: asn.abuse_email }));
        }
        if (asn.abuse_phone) {
            asnRows.appendChild(createKvRow('Abuse Phone', asn.abuse_phone, { mono: true, copyValue: asn.abuse_phone }));
        }
        if (asn.created) asnRows.appendChild(createKvRow('Registered Date', formatShortDate(asn.created)));
        if (asn.updated) asnRows.appendChild(createKvRow('Last Updated', formatShortDate(asn.updated)));

        renderStatusBadges(data.statuses, el('res-asn-statuses'), el('res-asn-status-detail'));
    }

    // --- RAW VIEWER TABS (Formatted Text vs Raw RDAP JSON) ---
    function setRawTab(tab) {
        if (!currentResult) return;
        if (tab === 'json' && !currentResult.rdap_raw) tab = 'text';
        activeRawTab = tab;

        const tabText = el('tab-raw-text');
        const tabJson = el('tab-raw-json');
        const pre = el('res-raw');

        const activeCls = 'px-3 py-1 rounded-md text-xs font-bold bg-blue-600 text-white shadow-sm';
        const inactiveCls = 'px-3 py-1 rounded-md text-xs font-bold text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-800 transition-colors';

        tabText.className = tab === 'text' ? activeCls : inactiveCls;
        tabText.setAttribute('aria-selected', String(tab === 'text'));

        if (currentResult.rdap_raw) {
            tabJson.classList.remove('hidden');
            tabJson.className = tab === 'json' ? activeCls : inactiveCls;
            tabJson.setAttribute('aria-selected', String(tab === 'json'));
        } else {
            tabJson.classList.add('hidden');
        }

        if (tab === 'json' && currentResult.rdap_raw) {
            pre.textContent = JSON.stringify(currentResult.rdap_raw, null, 2);
        } else {
            pre.textContent = currentResult.raw || '';
        }
    }

    function downloadRaw() {
        if (!currentResult) return;
        const isJson = activeRawTab === 'json' && currentResult.rdap_raw;
        const content = isJson
            ? JSON.stringify(currentResult.rdap_raw, null, 2)
            : (currentResult.raw || '');
        const ext = isJson ? 'json' : 'txt';
        const mime = isJson ? 'application/json' : 'text/plain';
        const safeName = String(currentResult.normalized || 'whois').replace(/[^a-z0-9.-]/gi, '_');

        const blob = new Blob([content], { type: `${mime};charset=utf-8` });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `whois-${safeName}.${ext}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast(`Downloaded whois-${safeName}.${ext}`);
    }

    // --- MAIN LOOKUP EXECUTION ---
    async function lookup({ pushHistory = true } = {}) {
        const input = el('queryInput');
        const cleaned = cleanUserQuery(input.value);
        if (!cleaned) return;
        input.value = cleaned;
        syncClearBtn();

        const results = el('results');
        const errorMsg = el('error-msg');
        const loadingBox = el('loading-skeleton');
        const searchBtn = el('searchBtn');

        // Reset sections
        results.classList.add('hidden');
        errorMsg.classList.add('hidden');
        el('domain-view').classList.add('hidden');
        el('ip-view').classList.add('hidden');
        el('asn-view').classList.add('hidden');
        el('special-state-card').classList.add('hidden');
        loadingBox.classList.remove('hidden');

        searchBtn.textContent = 'Searching...';
        searchBtn.disabled = true;
        searchBtn.classList.add('opacity-60', 'cursor-not-allowed');

        try {
            const res = await fetch(`/api/lookup/${encodeURIComponent(cleaned)}`);
            const data = await res.json();
            if (!res.ok || data.error) {
                throw new Error(data.error || `Lookup failed (HTTP ${res.status})`);
            }

            currentResult = data;
            saveRecentSearch(data.normalized || cleaned);
            updateCliSnippets(data.normalized || cleaned);

            if (pushHistory) {
                const nextPath = `/${encodeURIComponent(data.normalized || cleaned)}`;
                if (window.location.pathname !== nextPath) {
                    window.history.pushState({ q: data.normalized || cleaned }, '', nextPath);
                }
            }

            renderSummaryBanner(data);
            const isSpecial = renderSpecialNotice(data);

            if (!isSpecial) {
                if (data.type === 'ip') {
                    renderIpView(data);
                } else if (data.type === 'asn') {
                    renderAsnView(data);
                } else {
                    renderDomainView(data);
                }
            } else if (data.type === 'domain' && (data.dns?.v4?.length || data.dns?.v6?.length)) {
                renderDomainView(data);
            }

            setRawTab('text');
            results.classList.remove('hidden');
        } catch (err) {
            errorMsg.textContent = err.message || 'Lookup failed. Please check your input and try again.';
            errorMsg.classList.remove('hidden');
        } finally {
            loadingBox.classList.add('hidden');
            searchBtn.textContent = 'Search';
            searchBtn.disabled = false;
            searchBtn.classList.remove('opacity-60', 'cursor-not-allowed');
        }
    }

    function triggerLookup(targetQuery, { pushHistory = true } = {}) {
        const input = el('queryInput');
        if (!input) return;
        input.value = targetQuery;
        syncClearBtn();
        lookup({ pushHistory });
    }

    function syncClearBtn() {
        const input = el('queryInput');
        const clearBtn = el('clearInputBtn');
        if (!input || !clearBtn) return;
        clearBtn.classList.toggle('hidden', !input.value.trim());
    }

    // --- INITIALIZATION ---
    function init() {
        const yearEl = el('year');
        if (yearEl) yearEl.textContent = String(new Date().getFullYear());

        document.querySelectorAll('#themeToggleBtn, #themeToggleBtnMobile').forEach(btn => {
            btn.addEventListener('click', toggleTheme);
        });

        // If on /terms page, stop after wiring theme & year
        const form = el('lookupForm');
        if (!form) return;

        form.addEventListener('submit', (e) => {
            e.preventDefault();
            lookup({ pushHistory: true });
        });

        const input = el('queryInput');
        const clearBtn = el('clearInputBtn');
        if (input && clearBtn) {
            input.addEventListener('input', syncClearBtn);
            clearBtn.addEventListener('click', () => {
                input.value = '';
                syncClearBtn();
                input.focus();
            });
        }

        // Quick-try example pills
        document.querySelectorAll('[data-example-query]').forEach(btn => {
            btn.addEventListener('click', () => {
                const q = btn.getAttribute('data-example-query');
                if (q) triggerLookup(q);
            });
        });

        const clearRecentBtn = el('clear-recent-btn');
        if (clearRecentBtn) clearRecentBtn.addEventListener('click', clearRecentSearches);

        // Share Link button
        const shareBtn = el('shareLinkBtn');
        if (shareBtn) {
            shareBtn.addEventListener('click', () => {
                if (!currentResult) return;
                const shareUrl = `${window.location.origin}/${encodeURIComponent(currentResult.normalized)}`;
                copyToClipboard(shareUrl, 'Shareable link copied!');
            });
        }

        // Raw output tabs & actions
        el('tab-raw-text')?.addEventListener('click', () => setRawTab('text'));
        el('tab-raw-json')?.addEventListener('click', () => setRawTab('json'));
        el('copyRawBtn')?.addEventListener('click', () => {
            const label = activeRawTab === 'json' ? 'RDAP JSON copied!' : 'Raw report copied!';
            copyToClipboard(el('res-raw')?.textContent || '', label);
        });
        el('downloadRawBtn')?.addEventListener('click', downloadRaw);

        // CLI snippet copy cards
        el('copyCmd1')?.addEventListener('click', () => {
            const cmd = (el('cmd1')?.textContent || '').replace(/^\$\s*/, '').trim();
            copyToClipboard(cmd, 'CLI command copied!');
        });
        el('copyCmd2')?.addEventListener('click', () => {
            const cmd = (el('cmd2')?.textContent || '').replace(/^\$\s*/, '').trim();
            copyToClipboard(cmd, 'API command copied!');
        });

        // Client IP indicator (clickable to lookup own IP!)
        const myConnBtn = el('my-connection-btn');
        if (myConnBtn) {
            myConnBtn.addEventListener('click', () => {
                if (clientIpAddress) triggerLookup(clientIpAddress);
            });
        }

        fetch('https://ip.wiredalter.com/api/info')
            .then(r => r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status)))
            .then(data => {
                if (!data || !data.ip) throw new Error('No IP');
                clientIpAddress = data.ip;
                el('my-ip').textContent = data.ip;
                el('my-flag').textContent = getFlagEmoji(data.country_code);
                el('my-connection').classList.remove('hidden');
                startPlaceholderAnimation(data.ip);
            })
            .catch(() => {
                startPlaceholderAnimation(null);
            });

        renderRecentSearches();

        // Check URL path (/google.com) or query param (?q=google.com) for deep-link auto-lookup
        const readQueryFromLocation = () => {
            const params = new URLSearchParams(window.location.search);
            if (params.get('q')) return params.get('q');
            const pathSeg = decodeURIComponent(window.location.pathname.replace(/^\/+|\/+$/g, ''));
            if (pathSeg && pathSeg !== 'terms' && pathSeg !== 'index.html') {
                return pathSeg;
            }
            return null;
        };

        const initialQuery = readQueryFromLocation();
        if (initialQuery) {
            triggerLookup(initialQuery, { pushHistory: false });
        } else {
            updateCliSnippets('google.com');
        }

        window.addEventListener('popstate', () => {
            const q = readQueryFromLocation();
            if (q) {
                triggerLookup(q, { pushHistory: false });
            } else if (input) {
                input.value = '';
                syncClearBtn();
                el('results')?.classList.add('hidden');
            }
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
