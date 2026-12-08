# Subdomain Takeover Checker

Find subdomains that point at external services which may no longer be claimed —
the classic precondition for a **subdomain takeover**.

Built on the excellent [ProjectDiscovery](https://projectdiscovery.io) toolkit,
plus a small dependency-free Python checker that works over DNS-over-HTTPS.

## ⚠️ Responsible use

Run this **only on domains you own or are explicitly authorized to test**
(a bug-bounty program scope, a client engagement, your own infrastructure).
A flagged CNAME is a *candidate*, never a confirmed vulnerability — and
confirming one never requires actually taking a service over.

## What it does

`takeover_scan.sh` runs a 4-step pipeline:

1. **subfinder** enumerates subdomains of the target domain.
2. **dnsx** collects their CNAME records.
3. A fingerprint list flags CNAMEs pointing at 20+ takeover-prone services
   (GitHub Pages, Heroku, S3, Azure, CloudFront, Netlify, Vercel, Shopify…).
4. **httpx** probes the flagged subdomains and records status codes and titles.

Everything lands in `./results/<domain>-<timestamp>/` with a `report.txt` summary.

`check_cname.py` is a standalone second pass: it re-checks a host list over
Cloudflare DoH and reports whether each distinct CNAME target still resolves.
A target answering **NXDOMAIN** is dangling — the strongest takeover signal.

## Requirements

- `subfinder`, `dnsx`, `httpx` on your `PATH`
  (see [lightweight-recon-setup](https://github.com/amir-egypt/lightweight-recon-setup) for a 5-minute install)
- Python 3 for `check_cname.py` (standard library only)

## Usage

```bash
./takeover_scan.sh example.com
python3 check_cname.py subdomains.txt
```

## Field notes

This pipeline was used for a passive, in-scope review of 758 subdomains:
688 resolved, 24 had CNAMEs — and every target still resolved, so **no**
takeover candidates were confirmed. A clean result is a valid result;
the tool reports candidates honestly instead of inflating findings.

## License

MIT
