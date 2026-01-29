#!/usr/bin/env python3
"""ipneighbors - find what else lives on an IP: reverse DNS plus shared-hosting lookups.

For every IP (or each address in a CIDR) it collects:
  * the PTR record
  * domains seen pointing at that IP in passive DNS (rapiddns.io, hackertarget)
and reports them as a table, JSON or CSV. Accepts hostnames too (resolved first).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import html
import ipaddress
import json
import re
import socket
import sys
import urllib.parse
import urllib.request

UA = "ipneighbors/1.0"


def fetch(url: str, timeout: float) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def parse_rapiddns_table(page: str) -> list[list[str]]:
    """Pull rows out of rapiddns.io's results table without needing bs4."""
    m = re.search(r'<table[^>]*id="table"[^>]*>(.*?)</table>', page, re.S)
    if not m:
        return []
    rows = []
    for tr in re.findall(r"<tr>(.*?)</tr>", m.group(1), re.S):
        cells = [html.unescape(re.sub(r"<[^>]+>", "", c)).strip() for c in re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S)]
        if cells:
            rows.append(cells)
    return rows


def from_rapiddns(ip: str, timeout: float) -> set[str]:
    rows = parse_rapiddns_table(fetch(f"https://rapiddns.io/s/{urllib.parse.quote(ip)}?full=1", timeout))
    return {r[0].lower().rstrip(".") for r in rows if r and "." in r[0]}


def from_hackertarget(ip: str, timeout: float) -> set[str]:
    text = fetch(f"https://api.hackertarget.com/reverseiplookup/?q={urllib.parse.quote(ip)}", timeout)
    if "error" in text.lower() or "API count" in text or "No DNS" in text:
        return set()
    return {ln.strip().lower() for ln in text.splitlines() if "." in ln}


SOURCES = {"rapiddns": from_rapiddns, "hackertarget": from_hackertarget}


def ptr(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def expand(targets: list[str], limit: int) -> list[str]:
    ips: list[str] = []
    for t in targets:
        try:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses > limit:
                raise SystemExit(f"[!] {t} is {net.num_addresses} addresses; raise --max-ips to allow")
            ips.extend(str(h) for h in (list(net.hosts()) or [net.network_address]))
        except ValueError:
            try:
                ips.extend(sorted({ai[4][0] for ai in socket.getaddrinfo(t, None, socket.AF_INET)}))
            except socket.gaierror:
                print(f"[!] cannot resolve {t}", file=sys.stderr)
    return list(dict.fromkeys(ips))


def unique_domains(results: list[dict]) -> list[str]:
    """Merged, sorted set of every domain seen across all looked-up IPs."""
    return sorted({d for r in results for d in r.get("domains", [])})


def lookup(ip: str, sources: list[str], timeout: float, passive: bool) -> dict:
    rec = {"ip": ip, "ptr": ptr(ip), "domains": [], "errors": {}}
    if passive:
        names: set[str] = set()
        for s in sources:
            try:
                names |= SOURCES[s](ip, timeout)
            except Exception as e:
                rec["errors"][s] = f"{type(e).__name__}: {e}"
        rec["domains"] = sorted(names)
    return rec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Reverse DNS and shared-hosting lookup for IPs.")
    ap.add_argument("targets", nargs="+", help="IP, CIDR or hostname")
    ap.add_argument("-s", "--sources", default="rapiddns,hackertarget")
    ap.add_argument("--ptr-only", action="store_true", help="skip passive DNS sources")
    ap.add_argument("-f", "--format", choices=["table", "json", "csv"], default="table")
    ap.add_argument("-o", "--output", help="write output to a file instead of stdout")
    ap.add_argument("--unique", action="store_true",
                    help="print only the merged set of unique domains across all targets")
    ap.add_argument("-t", "--timeout", type=float, default=20.0)
    ap.add_argument("-w", "--workers", type=int, default=8)
    ap.add_argument("--max-ips", type=int, default=256)
    args = ap.parse_args(argv)

    sources = [s for s in args.sources.split(",") if s]
    bad = [s for s in sources if s not in SOURCES]
    if bad:
        ap.error(f"unknown source: {bad[0]}")
    ips = expand(args.targets, args.max_ips)
    with cf.ThreadPoolExecutor(args.workers) as ex:
        results = list(ex.map(lambda ip: lookup(ip, sources, args.timeout, not args.ptr_only), ips))

    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        if args.unique:
            print("\n".join(unique_domains(results)), file=out)
        elif args.format == "json":
            print(json.dumps(results, indent=2), file=out)
        elif args.format == "csv":
            w = csv.writer(out)
            w.writerow(["ip", "ptr", "domain"])
            for r in results:
                for d in r["domains"] or [""]:
                    w.writerow([r["ip"], r["ptr"], d])
        else:
            for r in results:
                print(f"{r['ip']:<16} {r['ptr'] or '-'}  ({len(r['domains'])} domain(s))", file=out)
                for d in r["domains"]:
                    print(f"    {d}", file=out)
                for s, e in r["errors"].items():
                    print(f"    [!] {s}: {e}", file=sys.stderr)
    finally:
        if args.output:
            out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
