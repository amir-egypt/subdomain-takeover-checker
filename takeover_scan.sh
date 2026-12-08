#!/usr/bin/env bash
# Subdomain takeover scanner — for use ONLY on domains you are authorized to test.
# Usage: ./takeover_scan.sh example.com
#
# Pipeline:
#   1. subfinder  — enumerate subdomains
#   2. dnsx       — collect CNAME records
#   3. grep       — flag CNAMEs pointing at services known to allow takeover
#   4. httpx      — probe the flagged subdomains over HTTP
#
# A flagged CNAME is a *candidate*, not a confirmed vulnerability. A takeover is
# only real if the external service is actually unclaimed — verify manually,
# and never claim a service that is not yours to test on.
set -euo pipefail
DOMAIN="${1:?Usage: $0 <domain-you-are-authorized-to-test>}"
OUT="./results/$DOMAIN-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"

echo "[1/4] subfinder..."
subfinder -d "$DOMAIN" -all -timeout 30 -silent -o "$OUT/subdomains.txt" || true

echo "[2/4] dnsx — extracting CNAMEs..."
dnsx -l "$OUT/subdomains.txt" -silent -cname -resp -o "$OUT/cname.txt" || true

echo "[3/4] flagging takeover-prone services in CNAME targets..."
# Keep the full "subdomain -> CNAME" line so the mapping is never lost,
# then extract just the subdomain (first field) for HTTP probing.
grep -Ei '[a-z0-9.-]+\.(github\.io|herokuapp\.com|s3\.amazonaws\.com|s3-website[^ ]*amazonaws\.com|azurewebsites\.net|cloudfront\.net|fastly\.net|pantheonsite\.io|netlify\.app|vercel\.app|surge\.sh|bitbucket\.io|ghost\.io|helpscoutdocs\.com|zendesk\.com|unbouncepages\.com|wpengine\.com|shopify\.com|statuspage\.io|uservoice\.com|freshdesk\.com)' "$OUT/cname.txt" | sort -u > "$OUT/suspect-cnames.txt" || true
awk '{print $1}' "$OUT/suspect-cnames.txt" | sort -u > "$OUT/suspect-subdomains.txt" || true

echo "[4/4] httpx — probing the candidates..."
httpx -l "$OUT/suspect-subdomains.txt" -silent -nc -sc -title -o "$OUT/suspect-http.txt" || true

{
  echo "Subdomain Takeover Scan — $DOMAIN"
  echo "Date: $(date -Is)"
  echo "Total subdomains: $(wc -l < "$OUT/subdomains.txt" 2>/dev/null || echo 0)"
  echo "Suspect CNAMEs (need manual verification — NOT confirmed vulnerabilities):"
  cat "$OUT/suspect-cnames.txt" 2>/dev/null || true
  echo
  echo "Note: a suspect is not a finding. Confirmation requires that the external"
  echo "service is genuinely unclaimed — verify without actually taking anything over."
} > "$OUT/report.txt"

echo "Done: $OUT/report.txt"
