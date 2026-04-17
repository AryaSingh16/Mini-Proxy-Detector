# Mini Proxy Detector

A small Python tool for checking whether a website or IP looks like it is sitting behind a proxy/CDN.

I built this to compare how a domain responds versus the direct IP response, then use response headers and status differences to flag proxy-like behavior.

## What it does

- Resolves domains to IP addresses
- Probes both the domain name and the direct IP
- Reads HTTP headers that often appear on CDNs or proxies
- Scores each target with a confidence value
- Shows results in a simple table and can export JSON
- Keeps running even when some targets fail

## What’s included

- `main.py` — command-line interface
- `detector.py` — scanning and detection logic
- `utils.py` — file loading, DNS resolution, JSON writing, and formatting helpers
- `requirements.txt` — required Python package
- `README.md` — what you’re reading now

## Requirements

- Python 3.8 or newer
- `httpx`

## Setup

```bash
python -m pip install -r requirements.txt
```

## How to use

Scan a few targets directly:

```bash
python main.py example.com 1.1.1.1 google.com
```

Scan from a file:

```bash
python main.py --file targets.txt
```

Save results to JSON:

```bash
python main.py --file targets.txt --output results.json
```

Adjust the scan behavior:

```bash
python main.py --concurrency 8 --timeout 6
```

## What the output means

- `Target` — the value you typed in
- `Resolved IP` — the first IP address found for a domain
- `Domain` / `IP` — HTTP status codes from each probe
- `Classification` — how likely the target is behind a proxy/CDN
- `Confidence` — a score from 0.00 to 1.00
- `Reason` — the main signal found during the check

## How detection works

The tool looks for headers and response patterns like:

- `Via`
- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Real-IP`
- `X-Cache`
- `CF-Ray`
- `CF-Cache-Status`
- `Server` values that match known CDN/proxy providers

It also checks whether the domain and the direct IP behave differently, for example if they return different status codes or headers.

## Example

```bash
python main.py example.com --output scan.json
```

Expected console output looks like:

```
Target | Resolved IP | Domain | IP | Classification | Confidence | Reason
------------------------------------------------------------------------------------------------------------
example.com | 93.184.216.34 | 200 | 200 | Likely Proxy/CDN | 0.78 | CF-Ray header indicates Cloudflare edge infrastructure.
```

## Notes

- This is a lightweight analysis tool, not a replacement for deep security testing.
- Direct IP probes may behave differently depending on how the server handles host headers.
- The tool disables HTTPS verification for direct IP checks so it can compare IP responses even when the certificate does not match.
