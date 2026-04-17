import argparse
import asyncio
import csv
import json
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

DEFAULT_TIMEOUT = 10.0
KNOWN_PROXY_PATTERNS = [
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "edgecast",
    "cdn",
    "cache",
    "squid",
    "varnish",
    "proxy",
    "incapsula",
    "netlify",
    "azureedge",
    "google",
    "ddos-guard",
]

HEADER_KEYS = [
    "via",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-cache",
    "x-cdn",
    "cf-ray",
    "cf-cache-status",
    "server",
    "cache-control",
    "x-powered-by",
]


@dataclass
class ScanResult:
    target: str
    scheme: str
    status_code: Optional[int]
    reason: Optional[str]
    headers: Dict[str, Optional[str]]
    proxy_flag: bool
    proxy_reasons: List[str]

    def as_output(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "scheme": self.scheme,
            "status_code": self.status_code,
            "reason": self.reason,
            "headers": self.headers,
            "proxy_flag": "Yes" if self.proxy_flag else "No",
            "proxy_reasons": self.proxy_reasons,
        }


def normalize_header_name(name: str) -> str:
    return name.lower().strip()


def extract_key_headers(headers: httpx.Headers) -> Dict[str, Optional[str]]:
    values = {}
    for key in HEADER_KEYS:
        values[key] = headers.get(key)
    return values


def detect_proxy_behavior(target: str, headers: Dict[str, Optional[str]]) -> List[str]:
    reasons: List[str] = []
    normalized_headers = {k.lower(): (v or "") for k, v in headers.items()}

    # Common proxy/CDN headers
    if normalized_headers.get("via"):
        reasons.append("Via header indicates intermediary proxy/CND")
    if normalized_headers.get("x-forwarded-for"):
        reasons.append("X-Forwarded-For header suggests traffic forwarding")
    if normalized_headers.get("x-forwarded-host"):
        reasons.append("X-Forwarded-Host header is often set by proxies/CDNs")
    if normalized_headers.get("x-real-ip"):
        reasons.append("X-Real-IP header suggests reverse proxy or load balancer")
    if normalized_headers.get("x-cache"):
        reasons.append("X-Cache header often appears on CDN or caching proxies")
    if normalized_headers.get("cf-ray"):
        reasons.append("CF-Ray header indicates Cloudflare network")
    if normalized_headers.get("cf-cache-status"):
        reasons.append("CF-Cache-Status header indicates Cloudflare CDN")
    if normalized_headers.get("cdn-loop"):
        reasons.append("CDN-Loop header indicates traffic passed through a CDN")

    server_header = normalized_headers.get("server", "")
    if server_header:
        server_low = server_header.lower()
        for pattern in KNOWN_PROXY_PATTERNS:
            if pattern in server_low:
                reasons.append(f"Server header contains known proxy/CDN keyword: {pattern}")
                break

    if not server_header and headers:
        reasons.append("No Server header present; some proxy/CDN frontends suppress it")

    return reasons


async def fetch_target(client: httpx.AsyncClient, target: str, timeout: float) -> ScanResult:
    candidates = [f"https://{target}", f"http://{target}"]

    for scheme_url in candidates:
        try:
            response = await client.get(scheme_url, follow_redirects=True)
            headers = extract_key_headers(response.headers)
            reasons = detect_proxy_behavior(target, headers)
            return ScanResult(
                target=target,
                scheme=scheme_url.split("://")[0],
                status_code=response.status_code,
                reason=response.reason_phrase,
                headers=headers,
                proxy_flag=bool(reasons),
                proxy_reasons=reasons,
            )
        except httpx.RequestError as exc:
            if scheme_url.startswith("http://"):
                return ScanResult(
                    target=target,
                    scheme="http",
                    status_code=None,
                    reason=str(exc),
                    headers={key: None for key in HEADER_KEYS},
                    proxy_flag=False,
                    proxy_reasons=["Host unreachable or timed out"],
                )
            # else continue to try http after https failures
        except Exception as exc:
            return ScanResult(
                target=target,
                scheme=scheme_url.split("://")[0],
                status_code=None,
                reason=str(exc),
                headers={key: None for key in HEADER_KEYS},
                proxy_flag=False,
                proxy_reasons=["Unhandled exception during request"],
            )

    return ScanResult(
        target=target,
        scheme="unknown",
        status_code=None,
        reason="All requests failed",
        headers={key: None for key in HEADER_KEYS},
        proxy_flag=False,
        proxy_reasons=["No reachable HTTP/HTTPS endpoint"],
    )


async def scan_targets(targets: List[str], timeout: float, concurrency: int) -> List[ScanResult]:
    results: List[ScanResult] = []
    semaphore = asyncio.Semaphore(concurrency)

    async with httpx.AsyncClient(timeout=timeout, verify=False) as client:

        async def bound_fetch(target: str) -> ScanResult:
            async with semaphore:
                return await fetch_target(client, target, timeout)

        tasks = [bound_fetch(target) for target in targets]
        for batch in asyncio.as_completed(tasks):
            results.append(await batch)

    return results


def load_targets_from_file(path: str) -> List[str]:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Target file not found: {path}")
    targets = []
    for line in file_path.read_text(encoding="utf-8").splitlines():
        item = line.strip()
        if item and not item.startswith("#"):
            targets.append(item)
    return targets


def save_json(results: List[ScanResult], path: str) -> None:
    payload = [result.as_output() for result in results]
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def save_csv(results: List[ScanResult], path: str) -> None:
    fieldnames = ["target", "scheme", "status_code", "reason", "proxy_flag", "proxy_reasons"] + HEADER_KEYS
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            row = {
                "target": result.target,
                "scheme": result.scheme,
                "status_code": result.status_code,
                "reason": result.reason,
                "proxy_flag": "Yes" if result.proxy_flag else "No",
                "proxy_reasons": "; ".join(result.proxy_reasons),
            }
            row.update(result.headers)
            writer.writerow(row)


def print_results(results: List[ScanResult], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps([result.as_output() for result in results], indent=2))
        return

    header_row = [
        "Target",
        "Scheme",
        "Status",
        "Proxy/CDN",
        "Flag Reasons",
        "Server",
        "Via",
        "X-Forwarded-For",
        "CF-Ray",
    ]
    print(" | ".join(header_row))
    print("-" * 120)
    for result in results:
        print(
            " | ".join(
                [
                    result.target,
                    result.scheme,
                    str(result.status_code or "-"),
                    "Yes" if result.proxy_flag else "No",
                    "; ".join(result.proxy_reasons) or "-",
                    result.headers.get("server") or "-",
                    result.headers.get("via") or "-",
                    result.headers.get("x-forwarded-for") or "-",
                    result.headers.get("cf-ray") or "-",
                ]
            )
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Mini Proxy Detector: analyze network responses from IPs/domains for proxy/CDN behavior"
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Target IPs or domains to scan",
    )
    parser.add_argument(
        "--file",
        "-f",
        help="Path to a file with one target per line",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Save results to a JSON or CSV file",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Display output as a table or JSON",
    )
    parser.add_argument(
        "--concurrency",
        "-c",
        type=int,
        default=5,
        help="Number of concurrent requests",
    )
    parser.add_argument(
        "--timeout",
        "-t",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="Request timeout in seconds",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    targets: List[str] = []

    if args.file:
        try:
            targets = load_targets_from_file(args.file)
        except Exception as exc:
            print(f"Error loading targets from file: {exc}", file=sys.stderr)
            return 1

    if args.targets:
        targets.extend(args.targets)

    if not targets:
        print("No targets provided. Use positional targets or --file.", file=sys.stderr)
        return 1

    unique_targets = list(dict.fromkeys(targets))

    try:
        results = asyncio.run(scan_targets(unique_targets, timeout=args.timeout, concurrency=args.concurrency))
    except KeyboardInterrupt:
        print("Scan aborted by user.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unexpected scan error: {exc}", file=sys.stderr)
        return 1

    print_results(results, args.format)

    if args.output:
        output_path = Path(args.output)
        try:
            if output_path.suffix.lower() == ".csv":
                save_csv(results, str(output_path))
            else:
                save_json(results, str(output_path))
            print(f"Results saved to {output_path}")
        except Exception as exc:
            print(f"Error saving output: {exc}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
