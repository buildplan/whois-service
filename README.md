# WiredAlter WHOIS Service

An RDAP-first, multi-tier registration intelligence web app and API for **Domains, IPv4/IPv6 Addresses, and ASNs**. Built as part of the [WiredAlter Network Intelligence Suite](https://www.wiredalter.com).

## Features

* **Official IANA RDAP Bootstrap + Thick RDAP Enrichment:** Routes Domain, IPv4, IPv6, and ASN queries directly to authoritative registries and RIRs (`Verisign`, `Nominet`, `ARIN`, `RIPE NCC`, `APNIC`, `LACNIC`, `AFRINIC`) using IANA's RDAP bootstrap—and automatically follows thin-registry `rel="related"` links to thick registrar RDAP endpoints for abuse contacts and registrant details.
* **Multi-Tier Legacy Fallback:** Gracefully falls back across `whois` system binary, Jisc (`.gov.uk` / `.ac.uk`), IANA referral discovery, and NPM libraries for non-RDAP TLDs.
* **Deep Registration & Security Signals:**
  * **DNSSEC Delegation:** Signed/Unsigned status plus expandable DS record details (Key Tag, Algorithm, Digest).
  * **EPP Domain Statuses:** Human-readable lock/health badges (`Transfer Lock`, `Delete Lock`, `Server Hold`, `Redemption Period`) with ICANN explanations.
  * **Lifecycle & Expiry Health:** Domain age calculation and color-coded expiry countdowns.
  * **Contacts & Privacy Awareness:** Public registrant organization/jurisdiction, official registrar contact forms (`contact-uri`), and RFC 9537 GDPR/privacy redaction detection.
* **DNS Snapshot & IP/ASN Intelligence:**
  * Parallel `A`, `AAAA`, `MX` (mail provider detection), `SPF`, `DMARC`, and `CAA` checks for domains, plus Reverse DNS (`PTR`) and `ip.wiredalter.com` geolocation/threat intelligence for IPs.
* **Smart Input & Shareable Deep Links:**
  * Automatic apex domain extraction from URLs/subdomains (`https://www.bbc.co.uk/news` → `bbc.co.uk`), Unicode IDN Punycode support (`münchen.de`), and instant RFC classification for private/reserved IPs & ASNs (`192.168.1.1`, `::1`, `AS64512`).
  * Direct browser URLs (`https://whois.wiredalter.com/google.com`) load the web UI and auto-run the lookup, while CLI tools (`curl`) receive a clean plain-text report from the exact same URL.
* **Privacy-First & Container-Hardened:**
  * Strict zero query logging in production (`DEBUG=true` opt-in only for local troubleshooting).
  * Bounded LRU in-memory cache (`500` entries, 1h TTL) designed to run safely inside a `128MB` non-root Docker Hardened Image (`dhi.io/node`).
  * Static minified Tailwind CSS v4 bundle (zero runtime CDN scripts).

---

## Usage

### Web Interface

Visit [whois.wiredalter.com](https://whois.wiredalter.com) or open a shareable link directly (e.g., `https://whois.wiredalter.com/google.com`, `/1.1.1.1`, or `/AS15169`).

### CLI / Developer API

#### 1. Formatted Text Report (CLI Friendly)

```bash
curl https://whois.wiredalter.com/google.com
```

```text
🔎 WiredAlter WHOIS Report: google.com
------------------------------------------------------------
Type:       DOMAIN | Source: RDAP Protocol (rdap.verisign.com + rdap.markmonitor.com)
Registrar:  MarkMonitor Inc. (IANA ID: 292)
Abuse:      abusecomplaints@markmonitor.com | +1.2086851750
Expires:    2028-09-14T04:00:00Z (628 days left)
DNSSEC:     Unsigned
Locks/EPP:  Delete Lock, Transfer Lock, Update Lock, Registry Delete Lock, ...
------------------------------------------------------------
IPv4:       142.251.30.102, ...
IPv6:       2a00:1450:4009:c17::66, ...
Mail (MX):  smtp.google.com [Google Workspace]
Mail Auth:  SPF ✓ | DMARC ✓ (reject)
------------------------------------------------------------
...
```

#### 2. Structured JSON API

```bash
curl https://whois.wiredalter.com/api/lookup/google.com
```

The JSON payload preserves backward-compatible `parsed` and `ips` fields for existing scripts while adding rich `registrar`, `dates`, `dnssec`, `statuses`, `contacts`, `dns`, `network`, `asn`, and `rdap_raw` objects:

```bash
# Legacy-compatible jq queries
curl -s https://whois.wiredalter.com/api/lookup/google.com | jq .parsed.expires
curl -s https://whois.wiredalter.com/api/lookup/google.com | jq .parsed.registrar

# Enriched RDAP fields
curl -s https://whois.wiredalter.com/api/lookup/cloudflare.com | jq '{registrar, dnssec, dates}'
curl -s https://whois.wiredalter.com/api/lookup/1.1.1.1 | jq '{network, ip_info, ptr: .dns.ptr}'
curl -s https://whois.wiredalter.com/api/lookup/AS15169 | jq .asn
```

#### 3. Health Check

```bash
curl https://whois.wiredalter.com/health
```

---

## Local Development

```bash
npm install
npm run build:css
npm test
npm start
```

* `npm run dev:css` — watch `src/styles.css` and `views/` during UI edits.
* `npm test` — run unit and HTTP integration tests via Node's built-in `node:test`.

---

## Self-Hosted Docker Deployment

### Quick Start (Pre-built Image)

```bash
git clone https://github.com/buildplan/whois-service.git
cd whois-service
docker compose up -d
```

### Build from Source

The multi-stage [Dockerfile](Dockerfile) compiles the minified Tailwind CSS v4 bundle (`views/styles.css`) in the builder stage, prunes `devDependencies`, and produces a minimal non-root runtime image using [Docker Hardened Images](https://docs.docker.com/dhi/).

1. Login to `dhi.io` (or switch the base image in `Dockerfile` to `node:24-slim` if building without DHI credentials):
   ```bash
   docker login dhi.io
   ```
2. Uncomment `build: .` in `docker-compose.yml` and build:
   ```bash
   docker compose up -d --build
   ```

## License

This project is licensed under the **MIT License**.
