"""
Deprecated thin wrapper around eval_2018.py kept for CLI backward compatibility.
Prefer calling `python eval_2018.py <csv-path>` directly.
"""
import argparse
import sys

import eval_2018


def main() -> None:
    ap = argparse.ArgumentParser(description="Evaluate SF-IDS model on CSE-CIC-IDS2018 (wrapper for eval_2018.py)")
    ap.add_argument("--csv", default="data/raw/Thursday-22-02-2018_WebAttacks.csv")
    ap.add_argument("--batch", type=int, default=8192)
    ap.add_argument("--fill-missing", action="store_true")
    args = ap.parse_args()

    sys.argv = ["eval_2018.py", args.csv, "--batch", str(args.batch)]
    if args.fill_missing:
        sys.argv.append("--fill-missing")
    eval_2018.main()


if __name__ == "__main__":
    main()
