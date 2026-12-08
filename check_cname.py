#!/usr/bin/env python3
"""Check CNAME records for a list of hosts using Cloudflare DNS-over-HTTPS.

Reads hosts from the file given as argv[1], prints each host's CNAME and DNS
status, writes cname-results.json, then checks whether every distinct CNAME
target still resolves (a target that returns NXDOMAIN is "dangling" — the
classic precondition for a subdomain takeover).

No API key needed. Usage: python3 check_cname.py hosts.txt
"""
import concurrent.futures, json, sys, urllib.request, urllib.parse

def doh(name, rtype):
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)

def check(host):
    try:
        res = doh(host, "CNAME")
        cnames = [a["data"].rstrip(".") for a in res.get("Answer", []) if a["type"] == 5]
        status = res.get("Status")
        return host, cnames, status
    except Exception as e:
        return host, [], f"error:{e}"

hosts = [l.strip() for l in open(sys.argv[1]) if l.strip()]
results = []
with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
    for host, cnames, status in ex.map(check, hosts):
        results.append((host, cnames, status))
        print(f"{host} status={status} cname={','.join(cnames) if cnames else '-'}", flush=True)

with open("cname-results.json", "w") as f:
    json.dump([{"host": h, "cnames": c, "status": s} for h, c, s in results], f, indent=1)

# For every distinct CNAME target, check if it resolves (dangling = NXDOMAIN)
targets = sorted({c for _, cs, _ in results for c in cs})
print("\n== CNAME targets resolution ==")
for t in targets:
    try:
        res = doh(t, "A")
        print(f"{t} status={res.get('Status')} answers={len(res.get('Answer', []))}")
    except Exception as e:
        print(f"{t} error:{e}")
