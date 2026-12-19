#!/usr/bin/env python3
"""Check CNAME records for a list of hosts using Cloudflare DNS-over-HTTPS.

Reads hosts from the file given as argv[1], prints each host's CNAME and DNS
status, then checks whether every distinct CNAME target still resolves (a
target that returns NXDOMAIN is "dangling" — the classic precondition for a
subdomain takeover).

Results are checkpointed as they arrive: each finished host is appended to
<out>.jsonl and flushed immediately, so if the run is interrupted (timeout,
network drop, Ctrl-C) nothing already checked is lost. Re-running the same
command resumes automatically, skipping hosts already in the checkpoint.
When the scan completes, the familiar cname-results.json is written too.

No API key needed. Usage: python3 check_cname.py hosts.txt [--out PREFIX]
                                                  [--workers N] [--fresh]
"""
import argparse, concurrent.futures, json, os, sys, urllib.request, urllib.parse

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

def load_checkpoint(path):
    """Return {host: record} from an existing .jsonl checkpoint, if any."""
    done = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    done[rec["host"]] = rec
                except (ValueError, KeyError):
                    continue  # torn last line from a hard kill: skip it
    return done

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("hosts", help="file with one host per line")
    ap.add_argument("--out", default="cname-results",
                    help="output prefix (default: cname-results)")
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--fresh", action="store_true",
                    help="ignore any existing checkpoint and start over")
    args = ap.parse_args()

    hosts = [l.strip() for l in open(args.hosts) if l.strip()]
    ckpt_path = args.out + ".jsonl"
    done = {} if args.fresh else load_checkpoint(ckpt_path)
    todo = [h for h in hosts if h not in done]
    if done:
        print(f"Resuming: {len(done)} hosts already in {ckpt_path}, "
              f"{len(todo)} remaining.", flush=True)

    mode = "w" if args.fresh else "a"
    if mode == "a" and os.path.exists(ckpt_path) and os.path.getsize(ckpt_path):
        with open(ckpt_path, "rb+") as f:  # seal a torn last line, if any
            f.seek(-1, os.SEEK_END)
            if f.read(1) != b"\n":
                f.write(b"\n")
    with open(ckpt_path, mode) as ckpt:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futures = {ex.submit(check, h): h for h in todo}
            for fut in concurrent.futures.as_completed(futures):
                host, cnames, status = fut.result()
                rec = {"host": host, "cnames": cnames, "status": status}
                done[host] = rec
                ckpt.write(json.dumps(rec) + "\n")
                ckpt.flush()  # the whole point: survive an interruption
                print(f"{host} status={status} "
                      f"cname={','.join(cnames) if cnames else '-'}", flush=True)

    results = [done[h] for h in hosts if h in done]
    with open(args.out + ".json", "w") as f:
        json.dump(results, f, indent=1)
    print(f"\n{len(results)}/{len(hosts)} hosts checked; "
          f"results in {args.out}.json (checkpoint: {ckpt_path})")

    # For every distinct CNAME target, check if it resolves (dangling = NXDOMAIN)
    targets = sorted({c for r in results for c in r["cnames"]})
    print("\n== CNAME targets resolution ==")
    for t in targets:
        try:
            res = doh(t, "A")
            print(f"{t} status={res.get('Status')} answers={len(res.get('Answer', []))}")
        except Exception as e:
            print(f"{t} error:{e}")

if __name__ == "__main__":
    main()
