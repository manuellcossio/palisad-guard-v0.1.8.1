#!/usr/bin/env python3
"""Palisad Guard load test — invoke p50/p99 latency on the local agent."""
from __future__ import annotations
import argparse, json, statistics, time, urllib.error, urllib.request

def invoke(url: str, body: dict) -> tuple[int, float]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        f"{url}/v1/invoke", data=data,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            r.read()
            code = r.status
    except urllib.error.HTTPError as e:
        e.read()
        code = e.code
    return code, (time.perf_counter() - t0) * 1000

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:9090")
    p.add_argument("--n", type=int, default=200)
    p.add_argument("--warmup", type=int, default=20)
    args = p.parse_args()

    body = {"tool": "file.read", "args": {"path": "/tmp/ok.txt"}, "session_id": "load"}
    for _ in range(args.warmup):
        invoke(args.url, body)

    samples = []
    codes = {}
    for i in range(args.n):
        b = dict(body)
        b["session_id"] = f"load-{i % 16}"
        code, ms = invoke(args.url, b)
        samples.append(ms)
        codes[code] = codes.get(code, 0) + 1

    samples.sort()
    def pct(q):
        idx = min(len(samples) - 1, int(q * (len(samples) - 1)))
        return samples[idx]

    print(f"n={args.n} codes={codes}")
    print(f"p50={pct(0.50):.2f}ms p95={pct(0.95):.2f}ms p99={pct(0.99):.2f}ms max={samples[-1]:.2f}ms mean={statistics.mean(samples):.2f}ms")
    if pct(0.99) > 50:
        print("WARN: p99 above 50ms target")
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
