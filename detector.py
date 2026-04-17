import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import httpx

from utils import is_ip_address, resolve_domain_to_ips

KEY_HEADERS = [
    "via",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "x-cache",
    "cf-ray",
    "cf-cache-status",
    "server",
    "cache-control",
    "x-powered-by",
]

KNOWN_SERVER_PATTERNS = [
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "edgecast",
    "cdn",
    "varnish",
    "squid",
    "incapsula",
    "netlify",
    "azureedge",
    "ddos-guard",
]

SIGNAL_WEIGHTS = {
    "via": 0.12,
    "x-forwarded-for": 0.15,
    "x-forwarded-host": 0.08,
    "x-real-ip": 0.08,
    "x-cache": 0.08,
    "cf-ray": 0.18,
    "cf-cache-status": 0.15,
    "server_pattern": 0.18,
    "no_server": 0.05,
    "domain_ip_status_mismatch": 0.12,
    "domain_ip_header_mismatch": 0.10,
}


@dataclass
class ProbeResult:
    destination: str
    host_header: Optional[str]
    scheme: str
    status_code: Optional[int]
    reason: Optional[str]
    headers: Dict[str, str]
    error: Optional[str]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "destination": self.destination,
            "host_header": self.host_header,
            "scheme": self.scheme,
            "status_code": self.status_code,
            "reason": self.reason,
            "headers": self.headers,
            "error": self.error,
        }


@dataclass
class ScanResult:
    target: str
    is_ip_target: bool
    resolved_ips: List[str]
    domain_probe: ProbeResult
    ip_probe: Optional[ProbeResult]
    classification: str
    confidence: float
    reasons: List[str]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "is_ip_target": self.is_ip_target,
            "resolved_ips": self.resolved_ips,
            "domain_probe": self.domain_probe.as_dict(),
            "ip_probe": self.ip_probe.as_dict() if self.ip_probe else None,
            "classification": self.classification,
            "confidence": round(self.confidence, 2),
            "reasons": self.reasons,
        }


def extract_headers(headers: httpx.Headers) -> Dict[str, str]:
    return {key: headers.get(key, "").strip() for key in KEY_HEADERS}


def analyze_headers(headers: Dict[str, str]) -> Tuple[List[str], float]:
    reasons: List[str] = []
    score = 0.0

    if headers.get("via"):
        reasons.append("Via header indicates traffic passed through an intermediary.")
        score += SIGNAL_WEIGHTS["via"]
    if headers.get("x-forwarded-for"):
        reasons.append("X-Forwarded-For is present, suggesting traffic forwarding.")
        score += SIGNAL_WEIGHTS["x-forwarded-for"]
    if headers.get("x-forwarded-host"):
        reasons.append("X-Forwarded-Host is present, often set by proxies or CDNs.")
        score += SIGNAL_WEIGHTS["x-forwarded-host"]
    if headers.get("x-real-ip"):
        reasons.append("X-Real-IP header suggests a reverse proxy or load balancer.")
        score += SIGNAL_WEIGHTS["x-real-ip"]
    if headers.get("x-cache"):
        reasons.append("X-Cache header often appears on caching proxies or CDN edges.")
        score += SIGNAL_WEIGHTS["x-cache"]
    if headers.get("cf-ray"):
        reasons.append("CF-Ray header indicates Cloudflare edge infrastructure.")
        score += SIGNAL_WEIGHTS["cf-ray"]
    if headers.get("cf-cache-status"):
        reasons.append("CF-Cache-Status header indicates Cloudflare CDN caching.")
        score += SIGNAL_WEIGHTS["cf-cache-status"]

    server = headers.get("server", "").lower()
    if server:
        for pattern in KNOWN_SERVER_PATTERNS:
            if pattern in server:
                reasons.append(f"Server header contains proxy/CDN keyword: {pattern}.")
                score += SIGNAL_WEIGHTS["server_pattern"]
                break
    else:
        reasons.append("No Server header was returned; some proxies/CDNs suppress it.")
        score += SIGNAL_WEIGHTS["no_server"]

    return reasons, min(score, 1.0)


def compare_probes(domain_result: ProbeResult, ip_result: ProbeResult) -> Tuple[List[str], float]:
    reasons: List[str] = []
    bonus = 0.0

    if domain_result.status_code != ip_result.status_code:
        reasons.append("Domain and direct IP returned different HTTP status codes.")
        bonus += SIGNAL_WEIGHTS["domain_ip_status_mismatch"]

    for header_name in ["server", "via", "x-forwarded-for", "cf-ray", "cf-cache-status"]:
        domain_value = domain_result.headers.get(header_name, "")
        ip_value = ip_result.headers.get(header_name, "")
        if domain_value != ip_value:
            reasons.append(f"{header_name} header differs between domain and direct IP.")
            bonus += SIGNAL_WEIGHTS["domain_ip_header_mismatch"]
            break

    return reasons, min(bonus, 1.0)


async def probe_destination(
    client: httpx.AsyncClient, destination: str, host_header: Optional[str], timeout: float
) -> ProbeResult:
    candidates = ["https", "http"]
    headers = {"Host": host_header} if host_header else None

    for scheme in candidates:
        url = f"{scheme}://{destination}"
        try:
            response = await client.get(url, headers=headers, follow_redirects=True)
            extracted = extract_headers(response.headers)
            return ProbeResult(
                destination=destination,
                host_header=host_header,
                scheme=scheme,
                status_code=response.status_code,
                reason=response.reason_phrase,
                headers=extracted,
                error=None,
            )
        except httpx.RequestError as exc:
            if scheme == "http":
                return ProbeResult(
                    destination=destination,
                    host_header=host_header,
                    scheme=scheme,
                    status_code=None,
                    reason=None,
                    headers={key: "" for key in KEY_HEADERS},
                    error=str(exc),
                )
        except Exception as exc:
            return ProbeResult(
                destination=destination,
                host_header=host_header,
                scheme=scheme,
                status_code=None,
                reason=None,
                headers={key: "" for key in KEY_HEADERS},
                error=str(exc),
            )

    return ProbeResult(
        destination=destination,
        host_header=host_header,
        scheme="unknown",
        status_code=None,
        reason=None,
        headers={key: "" for key in KEY_HEADERS},
        error="All connection attempts failed.",
    )


async def scan_target(target: str, timeout: float, semaphore: asyncio.Semaphore) -> ScanResult:
    async with semaphore:
        is_ip = is_ip_address(target)
        domain_probe: ProbeResult
        ip_probe: Optional[ProbeResult] = None
        resolved_ips: List[str] = []
        reasons: List[str] = []
        confidence = 0.0

        async with httpx.AsyncClient(timeout=timeout, verify=False) as client:
            if is_ip:
                domain_probe = await probe_destination(client, target, host_header=None, timeout=timeout)
                resolved_ips = [target]
            else:
                try:
                    resolved_ips = await asyncio.to_thread(resolve_domain_to_ips, target)
                except ValueError as exc:
                    resolved_ips = []
                    reasons.append(str(exc))

                domain_probe = await probe_destination(client, target, host_header=target, timeout=timeout)
                if resolved_ips:
                    ip_probe = await probe_destination(client, resolved_ips[0], host_header=target, timeout=timeout)

        domain_reasons, domain_score = analyze_headers(domain_probe.headers)
        reasons.extend(domain_reasons)
        confidence += domain_score

        if ip_probe:
            ip_reasons, ip_score = analyze_headers(ip_probe.headers)
            reasons.extend([f"Direct IP: {reason}" for reason in ip_reasons])
            confidence += ip_score * 0.5

            comparison_reasons, comparison_bonus = compare_probes(domain_probe, ip_probe)
            if comparison_reasons:
                reasons.extend(comparison_reasons)
                confidence += comparison_bonus

        confidence = min(confidence, 1.0)

        if confidence >= 0.60:
            classification = "Likely Proxy/CDN"
        elif confidence >= 0.30:
            classification = "Possible Proxy/CDN"
        else:
            classification = "No Proxy/CDN Detected"

        if domain_probe.error and not ip_probe:
            reasons.append(f"Domain probe failed: {domain_probe.error}")
        if ip_probe and ip_probe.error:
            reasons.append(f"Direct IP probe failed: {ip_probe.error}")

        return ScanResult(
            target=target,
            is_ip_target=is_ip,
            resolved_ips=resolved_ips,
            domain_probe=domain_probe,
            ip_probe=ip_probe,
            classification=classification,
            confidence=confidence,
            reasons=reasons,
        )


async def scan_targets(targets: List[str], timeout: float, concurrency: int) -> List[ScanResult]:
    semaphore = asyncio.Semaphore(concurrency)
    tasks = [scan_target(target, timeout, semaphore) for target in targets]
    return await asyncio.gather(*tasks)
