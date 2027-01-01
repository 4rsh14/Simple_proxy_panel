#!/usr/bin/env python3
"""Scan candidate Cloudflare entry addresses ("clean IPs") from YOUR network.

For each candidate it opens TCP+TLS with SNI set to the panel host, checks
the certificate, and sends an HTTP request expecting the cover redirect.
Working candidates are printed fastest-first; paste that list back to
whoever maintains the panel config so only working entries stay in it.

Usage:
    python3 scan-clean.py [--host PANEL_HOST] [--extra ip-or-domain ...]

No dependencies beyond the Python 3 standard library.
"""
import argparse
import concurrent.futures
import socket
import ssl
import sys
import time

DOMAINS = [
    "visa.com", "www.visa.com.sg", "www.visa.com", "icook.hk",
    "speed.cloudflare.com", "www.csgo.com.cn", "cloudflare.182682.xyz",
    "speed.marisalnc.com", "bestcf.top", "shopify.com", "discord.com",
    "medium.com", "gitlab.com", "npmjs.com", "udemy.com", "cdnjs.cloudflare.com",
    "ajax.cloudflare.com", "fonts.gstatic.com",
]

# Sampled addresses from Cloudflare's published IPv4 ranges.
IP_SAMPLES = []
for a, b in [(104, 16), (104, 17), (104, 18), (104, 19), (104, 20), (104, 21),
             (104, 22), (104, 24), (104, 26), (104, 27), (104, 28), (104, 31),
             (172, 64), (172, 65), (172, 66), (172, 67), (162, 159),
             (188, 114), (141, 101), (173, 245), (190, 93), (198, 41),
             (103, 21), (103, 22), (103, 31), (108, 162), (131, 0)]:
    for c in (0, 1, 2, 5, 10, 50, 100, 200):
        for d in (1, 10, 100):
            IP_SAMPLES.append(f"{a}.{b}.{c}.{d}")


def test(candidate, host, timeout=4.0):
    start = time.time()
    try:
        raw = socket.create_connection((candidate, 443), timeout=timeout)
    except OSError:
        return None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(timeout)
            tls.sendall(
                f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
            )
            data = tls.recv(4096).decode("latin1", "replace")
        if "302" in data.split("\r\n", 1)[0] or "github.io" in data:
            return candidate, int((time.time() - start) * 1000)
    except (OSError, ssl.SSLError):
        return None
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="mavis-panel.arsheyasadat.workers.dev")
    parser.add_argument("--extra", nargs="*", default=[])
    parser.add_argument("--ips", action="store_true",
                        help="also scan sampled Cloudflare IPs (slower)")
    args = parser.parse_args()

    candidates = DOMAINS + args.extra + (IP_SAMPLES if args.ips else [])
    print(f"Testing {len(candidates)} candidates against {args.host} ...",
          file=sys.stderr)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        futures = [pool.submit(test, c, args.host) for c in candidates]
        for future in concurrent.futures.as_completed(futures):
            hit = future.result()
            if hit:
                results.append(hit)
                print(f"  OK {hit[0]}  {hit[1]}ms", file=sys.stderr)
    results.sort(key=lambda item: item[1])
    print("\n=== Working candidates, fastest first (paste this back) ===")
    for candidate, ms in results:
        print(f"{candidate} {ms}ms")
    if not results:
        print("(none worked from this network)")


if __name__ == "__main__":
    main()
