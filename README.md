# subtak

Subdomain takeover verification scanner for bug bounty and penetration testing.

## Features

- Full recursive CNAME chain resolution with **cycle detection**
- **17 service fingerprints** with accurate real-world 404 strings
- HTTP body verification to confirm vs false positive
- Cloud IP detection (AWS / Azure / GCP CIDR matching)
- ThreadPoolExecutor with thread-safe per-call DNS resolver
- Color-coded terminal table + per-target takeover instructions
- JSON report output

## Install

```bash
pip install dnspython httpx
```

## Usage

```bash
# Scan from subdomain list
python3 subtak.py --list subs.txt

# Scan common prefixes on apex domain
python3 subtak.py --domain target.com

# Full options
python3 subtak.py --list subs.txt --threads 30 --proxy http://127.0.0.1:8080 --output report.json
```

## Verdicts

|Verdict     |Meaning                                                                                                                   |
|------------|--------------------------------------------------------------------------------------------------------------------------|
|`VULNERABLE`|Configured provider HTTP fingerprint matched. Reported confidence varies by provider (including MEDIUM); not proof of claimability. |
|`POTENTIAL` |Dangling CNAME (NXDOMAIN) or an unverified service match.                                                                 |
|`SAFE`      |No positive fingerprint verdict was produced. A service may still match, or DNS/HTTP checks may be incomplete.           |

## Verdict limitations

`VULNERABLE` is a verdict label, not a confidence level and not proof that a hostname is currently claimable. The separate `confidence` field comes from the provider fingerprint definition and may be `HIGH` or `MEDIUM` (for example, Tumblr and WordPress.com are configured as `MEDIUM`). Provider fingerprints can become stale, shared error pages can produce false positives, and service-specific prerequisites may apply. Confirm the provider's current claimability conditions using a domain you control or a documented, non-invasive check. Never register or configure a third-party hostname to test a suspected takeover.

`SAFE` means only that this scan did not produce a positive fingerprint verdict. The scanner initializes the verdict to `SAFE` and can return it when DNS resolution times out, when no CNAME fingerprint matches, or when an HTTP request fails to confirm a matched service. A supported service may therefore appear in `matched_service` while the verdict remains `SAFE`, and DNS/HTTP checks may be incomplete. Inspect `dns_status`, `matched_service`, `fingerprint_hit`, and the HTTP status alongside the verdict; a `SAFE` label is not evidence that no supported indicator exists.

The HTTP probe currently disables TLS certificate verification (`verify=False`). Treat HTTPS observations as content signals only; certificate identity is not validated by this scanner. Do not rely on it to establish endpoint authenticity on an untrusted network.

## Fingerprint Coverage

GitHub Pages, Heroku, Fastly, Shopify, Tumblr, WordPress.com, Surge.sh,
Pantheon, Ghost.io, Readme.io, HubSpot, Zendesk, Cargo, Feedpress,
Bitbucket Pages, AWS S3/Elastic Beanstalk, Azure

## Notes

- `☁` tag in CNAME column = final A record resolves to cloud provider IP range
- For best results, pipe subdomains from `subfinder`, `amass`, or `assetfinder` into `--list`
- DNS timeout: 3s/hop, max 10 hops. HTTP timeout: 5s.

```bash
subfinder -d target.com -silent | python3 subtak.py --list /dev/stdin
```

## Author

[zwanski](https://zwanski.bio) — Zwanski Tech / Tinosoft Informatique

## Responsible use

Run discovery and verification only for domains you own or are explicitly authorized to assess. A dangling CNAME or matching provider fingerprint is not permission to claim a hostname. Do not register a third-party service, upload content, or otherwise attempt to take over a domain as part of verification. Report suspected dangling records privately to the asset owner or through the authorized program.

## Interpreting findings

Treat POTENTIAL as a lead requiring manual verification. Provider error pages and DNS answers can change; fingerprints can be stale or shared by non-vulnerable configurations. A SAFE result means this scanner found no supported indicator, not that the hostname is secure.

## Contributing

Bug reports and pull requests are welcome. Include the provider, sanitized DNS/CNAME evidence, the observed HTTP response, reproduction steps using an authorized test domain, and the expected versus actual verdict. Do not include customer data, credentials, or unredacted private targets.

## Project discovery

**Suggested GitHub topics:** subdomain-takeover, dns, reconnaissance, bug-bounty, security-tools, python

For bug reports and feature requests, open a GitHub issue with a minimal reproduction and sanitized evidence. Contributions should include tests or a clear validation procedure. Please read the license before reusing or redistributing this project.
