import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import List

from detector import ScanResult, scan_targets
from utils import load_targets_from_file, write_json, shorten


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Mini Proxy Detector: compare domain and direct IP responses to identify proxy/CDN behavior"
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Target domains or IP addresses to scan",
    )
    parser.add_argument(
        "--file",
        "-f",
        help="Path to a file containing one target per line",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Save structured JSON results to a file",
    )
    parser.add_argument(
        "--concurrency",
        "-c",
        type=int,
        default=6,
        help="Number of concurrent probes",
    )
    parser.add_argument(
        "--timeout",
        "-t",
        type=float,
        default=10.0,
        help="Request timeout in seconds",
    )
    return parser.parse_args()


def print_table(results: List[ScanResult]) -> None:
    header = [
        "Target",
        "Resolved IP",
        "Domain",
        "IP",
        "Classification",
        "Confidence",
        "Reason",
    ]
    print(" | ".join(header))
    print("-" * 140)

    for result in results:
        resolved_ip = result.resolved_ips[0] if result.resolved_ips else "-"
        domain_status = str(result.domain_probe.status_code or "-")
        ip_status = str(result.ip_probe.status_code or "-") if result.ip_probe else "-"
        reason = shorten(result.reasons[0] if result.reasons else "-", 50)

        print(
            " | ".join(
                [
                    result.target,
                    resolved_ip,
                    domain_status,
                    ip_status,
                    result.classification,
                    f"{result.confidence:.2f}",
                    reason,
                ]
            )
        )


def main() -> int:
    args = parse_args()
    targets: List[str] = []

    if args.file:
        try:
            targets.extend(load_targets_from_file(args.file))
        except Exception as exc:
            print(f"Error loading targets from file: {exc}", file=sys.stderr)
            return 1

    if args.targets:
        targets.extend(args.targets)

    targets = [target.strip() for target in targets if target and not target.startswith("#")]
    if not targets:
        print("No targets provided. Use positional targets or --file.", file=sys.stderr)
        return 1

    try:
        results = asyncio.run(scan_targets(targets, timeout=args.timeout, concurrency=args.concurrency))
    except KeyboardInterrupt:
        print("Scan aborted by user.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unexpected error during scanning: {exc}", file=sys.stderr)
        return 1

    print_table(results)

    if args.output:
        try:
            write_json(args.output, [result.as_dict() for result in results])
            print(f"Results saved to {Path(args.output).resolve()}")
        except Exception as exc:
            print(f"Error saving output file: {exc}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
