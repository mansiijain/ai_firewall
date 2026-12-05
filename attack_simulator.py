"""
SF-IDS - Live attack & Denial-of-Wallet simulator.
Replays held-out flows against /predict or simulates a DoW burst against /v1/ml/infer.

Usage:
    python attack_simulator.py --url http://127.0.0.1:8000 --n 100 --delay 0.05
    python attack_simulator.py --mode dow --n 30 --delay 0.01
"""
import argparse
import random
import time

import pandas as pd
import requests

GREEN, RED, YELLOW, CYAN, RESET = "\033[92m", "\033[91m", "\033[93m", "\033[96m", "\033[0m"


def percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round(q * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def run_ids_replay(url: str, n: int, delay: float) -> None:
    df = pd.read_csv("artifacts/demo_traffic.csv").head(n)
    features = [c for c in df.columns if c != "Label"]
    correct, blocked, latencies = 0, 0, []

    print(f"Replaying {len(df)} flows against {url}/predict\n")
    for _, row in df.iterrows():
        payload = {
            "values": row[features].astype(float).tolist(),
            "src": f"10.0.{random.randint(0, 255)}.{random.randint(1, 254)}",
        }
        resp = requests.post(f"{url}/predict", json=payload, timeout=10)
        r = resp.json()
        truth = row["Label"]
        pred = r.get("classification", "UNKNOWN")
        action = r.get("action", "BLOCK" if resp.status_code == 403 else "THROTTLE")
        ok = truth == pred
        correct += ok
        blocked += action == "BLOCK"
        latencies.append(float(r.get("latency_ms", 0.0)))
        color = GREEN if action == "ALLOW" else RED if action == "BLOCK" else YELLOW
        mark = "✓" if ok else "✗"
        print(
            f"{mark} {color}{action:8}{RESET} pred={pred:<20} truth={truth:<20} "
            f"conf={r.get('confidence', 0.0):.2f} {r.get('latency_ms', 0.0):.1f}ms"
        )
        time.sleep(delay)

    lat = sorted(latencies)
    print(f"\nAccuracy on replayed flows: {correct}/{len(df)} = {correct / max(len(df), 1):.1%}")
    print(
        f"Blocked: {blocked} | median latency {percentile(lat, 0.50):.1f} ms | "
        f"p95 {percentile(lat, 0.95):.1f} ms"
    )


def run_dow_burst(url: str, n: int, delay: float, attacker_ip: str = "10.99.99.50") -> None:
    print(f"Simulating Denial-of-Wallet flood ({n} requests) from {attacker_ip} -> {url}/v1/ml/infer\n")
    counts: dict[str, int] = {}
    saved_total = 0.0
    for i in range(n):
        resp = requests.post(
            f"{url}/v1/ml/infer",
            json={
                "inputs": [round(random.uniform(0.05, 0.95), 3) for _ in range(4)],
                "src": attacker_ip,
            },
            timeout=10,
        )
        data = resp.json()
        action = data.get("action", "UNKNOWN")
        counts[action] = counts.get(action, 0) + 1
        saved_total += float(data.get("cost_saved_usd", 0.0))
        color = GREEN if action == "ALLOW" else RED if action == "BLOCK" else YELLOW
        print(
            f"[{i+1:02d}] HTTP {resp.status_code} {color}{action:8}{RESET} "
            f"threat={data.get('threat_type', '-'):<22} dow_risk={data.get('dow_risk', 0):.2f}"
        )
        time.sleep(delay)

    print(f"\n{CYAN}DoW Simulation Summary:{RESET} {counts} | est. compute saved: ${saved_total:.6f}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--mode", choices=["ids", "dow"], default="ids")
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--delay", type=float, default=0.05)
    args = ap.parse_args()

    url = args.url.rstrip("/")
    if args.mode == "dow":
        run_dow_burst(url, args.n, args.delay)
    else:
        run_ids_replay(url, args.n, args.delay)


if __name__ == "__main__":
    main()
