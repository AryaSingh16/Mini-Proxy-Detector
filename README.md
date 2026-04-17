# Mini Proxy Detector

A polished Python network analysis tool that compares domain and direct IP responses to identify potential proxy/CDN behavior.

## Features

- Probes both domain and direct IP endpoints for each target
- Resolves domains to IP addresses and compares response differences
- Detects proxy/CDN indicators using multiple HTTP headers
- Calculates a confidence score (0–1) for each target
- Prints a clean terminal summary table
- Saves structured JSON results when requested
- Handles timeouts, DNS failures, and unreachable hosts gracefully

## Project Structure

- `main.py` — CLI entry point
- `detector.py` — request and detection logic
- `utils.py` — helpers for target loading, DNS resolution, and JSON output
- `requirements.txt` — Python dependency list
- `README.md` — usage instructions and feature overview

## Requirements

- Python 3.8+
- `httpx`

## Installation

```bash
python -m pip install -r requirements.txt
```

## Usage

Scan domains and/or IP addresses directly:

```bash
python main.py example.com 1.1.1.1 google.com
```

Scan targets from a file:

```bash
python main.py --file targets.txt
```

Save structured JSON output:

```bash
python main.py --file targets.txt --output results.json
```

Control concurrency and timeout:

```bash
python main.py --concurrency 8 --timeout 6
```

## Output Fields

- `Target` — original domain or IP provided by the user
- `Resolved IP` — first resolved IP for the domain
- `Domain` / `IP` — HTTP status codes from each probe
- `Classification` — likelihood of proxy/CDN behavior
- `Confidence` — score from 0.00 to 1.00
- `Reason` — main detection signal or mismatch explanation

## Detection Logic

The tool looks for proxy/CDN signals such as:

- `Via`
- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Real-IP`
- `X-Cache`
- `CF-Ray`
- `CF-Cache-Status`
- `Server` values matching known CDN/proxy providers

It also compares domain and direct IP probes to detect:

- mismatched status codes
- different header values between the two paths

## Example

```bash
python main.py example.com --output scan.json
```

Sample table output:

```
Target | Resolved IP | Domain | IP | Classification | Confidence | Reason
------------------------------------------------------------------------------------------------------------
example.com | 93.184.216.34 | 200 | 200 | Likely Proxy/CDN | 0.78 | CF-Ray header indicates Cloudflare edge infrastructure.
```

## Notes

- The tool is meant for basic network behavior analysis, not for definitive security classification.
- Direct IP requests may behave differently depending on the server configuration and host header handling.
- TLS verification is disabled for direct probes to allow IP-based HTTPS comparisons.
