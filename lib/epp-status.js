'use strict';

/**
 * ICANN EPP & RIR status dictionary.
 * Normalizes both camelCase WHOIS codes ("clientTransferProhibited")
 * and space-separated RDAP codes ("client transfer prohibited").
 */
const STATUS_CATALOG = {
    clienttransferprohibited: {
        code: 'clientTransferProhibited',
        label: 'Transfer Lock',
        category: 'lock',
        description: 'Registrar lock is active, preventing unauthorized transfers to another registrar.'
    },
    servertransferprohibited: {
        code: 'serverTransferProhibited',
        label: 'Registry Transfer Lock',
        category: 'lock',
        description: 'Registry-level transfer lock is active for elevated domain protection.'
    },
    clientdeleteprohibited: {
        code: 'clientDeleteProhibited',
        label: 'Delete Lock',
        category: 'lock',
        description: 'Registrar lock prevents accidental or unauthorized domain deletion.'
    },
    serverdeleteprohibited: {
        code: 'serverDeleteProhibited',
        label: 'Registry Delete Lock',
        category: 'lock',
        description: 'Registry-level lock prevents domain deletion directly at the registry.'
    },
    clientupdateprohibited: {
        code: 'clientUpdateProhibited',
        label: 'Update Lock',
        category: 'lock',
        description: 'Registrar lock prevents unauthorized modifications to domain records.'
    },
    serverupdateprohibited: {
        code: 'serverUpdateProhibited',
        label: 'Registry Update Lock',
        category: 'lock',
        description: 'Registry-level lock restricts changes unless authorized via registry protocol.'
    },
    clientrenewprohibited: {
        code: 'clientRenewProhibited',
        label: 'Renew Restricted',
        category: 'warning',
        description: 'Registrar has restricted automatic or manual domain renewals.'
    },
    serverrenewprohibited: {
        code: 'serverRenewProhibited',
        label: 'Registry Renew Lock',
        category: 'warning',
        description: 'Registry has restricted renewals for this domain.'
    },
    ok: {
        code: 'ok',
        label: 'OK / Active',
        category: 'active',
        description: 'Standard active registration with no pending operations or lock restrictions.'
    },
    active: {
        code: 'active',
        label: 'Active',
        category: 'active',
        description: 'Resource registration is currently active and operational.'
    },
    connect: {
        code: 'connect',
        label: 'Connected',
        category: 'active',
        description: 'Domain is delegated and active in the TLD zone (common in European registries).'
    },
    registered: {
        code: 'registered',
        label: 'Registered',
        category: 'active',
        description: 'Domain is actively registered with the TLD registry.'
    },
    associated: {
        code: 'associated',
        label: 'Associated',
        category: 'active',
        description: 'Object is linked to one or more active domain or network records.'
    },
    validated: {
        code: 'validated',
        label: 'Validated',
        category: 'active',
        description: 'Contact or resource data has been verified by the registry/RIR.'
    },
    allocated: {
        code: 'allocated',
        label: 'Allocated',
        category: 'active',
        description: 'IP block or ASN allocated by a Regional Internet Registry (RIR).'
    },
    assigned: {
        code: 'assigned',
        label: 'Assigned',
        category: 'active',
        description: 'IP block or ASN assigned to an end-user organization.'
    },
    legacy: {
        code: 'legacy',
        label: 'Legacy Allocation',
        category: 'info',
        description: 'Historical Internet resource allocated prior to modern RIR formation.'
    },
    administrative: {
        code: 'administrative',
        label: 'Administrative',
        category: 'info',
        description: 'Administrative registry allocation or reserved block.'
    },
    locked: {
        code: 'locked',
        label: 'Locked',
        category: 'lock',
        description: 'Resource has registry or registrar modification locks enabled.'
    },
    addperiod: {
        code: 'addPeriod',
        label: 'Add Grace Period',
        category: 'info',
        description: 'Initial ~5-day grace period immediately following new domain registration.'
    },
    autorenewperiod: {
        code: 'autoRenewPeriod',
        label: 'Auto-Renew Grace',
        category: 'info',
        description: 'Grace window (~45 days) after automatic registry renewal.'
    },
    renewperiod: {
        code: 'renewPeriod',
        label: 'Renew Grace Period',
        category: 'info',
        description: 'Grace window (~5 days) immediately after an explicit domain renewal.'
    },
    transferperiod: {
        code: 'transferPeriod',
        label: 'Transfer Grace Period',
        category: 'info',
        description: 'Grace window (~5 days) after a completed registrar-to-registrar transfer.'
    },
    inactive: {
        code: 'inactive',
        label: 'Inactive (No DNS)',
        category: 'warning',
        description: 'Registered, but no nameservers are delegated so the domain will not resolve.'
    },
    pendingcreate: {
        code: 'pendingCreate',
        label: 'Pending Create',
        category: 'warning',
        description: 'Domain registration request is currently being processed by the registry.'
    },
    pendingrenew: {
        code: 'pendingRenew',
        label: 'Pending Renew',
        category: 'warning',
        description: 'Renewal request has been submitted and is awaiting registry completion.'
    },
    pendingtransfer: {
        code: 'pendingTransfer',
        label: 'Pending Transfer',
        category: 'warning',
        description: 'Registrar transfer is currently in progress.'
    },
    pendingupdate: {
        code: 'pendingUpdate',
        label: 'Pending Update',
        category: 'warning',
        description: 'Modification request is currently being processed by the registry.'
    },
    pendingrestore: {
        code: 'pendingRestore',
        label: 'Pending Restore',
        category: 'warning',
        description: 'Registrar requested restoration from Redemption Period; awaiting restore report.'
    },
    clienthold: {
        code: 'clientHold',
        label: 'Client Hold (Suspended)',
        category: 'danger',
        description: 'Registrar suspended DNS resolution (typically due to billing, verification, or abuse).'
    },
    serverhold: {
        code: 'serverHold',
        label: 'Server Hold (Registry Suspended)',
        category: 'danger',
        description: 'Registry removed domain from DNS resolution due to legal, policy, or security action.'
    },
    redemptionperiod: {
        code: 'redemptionPeriod',
        label: 'Redemption Period',
        category: 'danger',
        description: 'Domain expired and entered a ~30-day recovery window before permanent deletion.'
    },
    pendingdelete: {
        code: 'pendingDelete',
        label: 'Pending Delete',
        category: 'danger',
        description: 'Scheduled for permanent purge from the registry (~5 days); cannot be restored.'
    }
};

function normalizeStatusToken(raw) {
    if (!raw || typeof raw !== 'string') return null;
    // Strip trailing URLs or parenthetical references often present in legacy WHOIS
    let cleaned = raw
        .replace(/\(?\s*https?:\/\/\S+\s*\)?/gi, '')
        .replace(/^domain status:\s*/i, '')
        .replace(/^status:\s*/i, '')
        .trim();

    if (!cleaned) return null;

    // Some registries return comma-separated statuses on one line
    const key = cleaned.toLowerCase().replace(/[\s_-]+/g, '');
    if (STATUS_CATALOG[key]) {
        return { ...STATUS_CATALOG[key], raw: cleaned };
    }

    // Humanize unknown status cleanly
    const label = cleaned
        .replace(/([a-z])([A-Z])/g, '$1 $2')
        .replace(/[_-]+/g, ' ')
        .replace(/\b\w/g, c => c.toUpperCase());

    return {
        code: cleaned,
        label,
        category: 'info',
        description: `Registry status reported as "${cleaned}".`,
        raw: cleaned
    };
}

function parseStatusList(rawStatuses) {
    if (!Array.isArray(rawStatuses)) return [];
    const seen = new Set();
    const out = [];

    for (const entry of rawStatuses) {
        if (!entry || typeof entry !== 'string') continue;
        // Handle occasional comma-separated WHOIS status lines (e.g. "clientTransferProhibited, clientDeleteProhibited")
        const parts = entry.includes(',') ? entry.split(',') : [entry];
        for (const part of parts) {
            const parsed = normalizeStatusToken(part);
            if (!parsed) continue;
            const dedupeKey = parsed.code.toLowerCase();
            if (!seen.has(dedupeKey)) {
                seen.add(dedupeKey);
                out.push(parsed);
            }
        }
    }
    return out;
}

module.exports = { normalizeStatusToken, parseStatusList, STATUS_CATALOG };
