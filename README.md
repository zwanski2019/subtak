# subtak

**Subdomain takeover verification scanner for bug bounty hunters and pentesters.** subtak follows each subdomain's full CNAME chain, matches the final target against 17 provider fingerprints, then fetches the page to check for the provider's "unclaimed" error before it calls anything vulnerable.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![CI](https://github.com/zwanski2019/subtak/actions/workflows/ci.yml/badge.svg)](https://github.com/zwanski2019/subtak/actions/workflows/ci.yml)
[![Last commit](https://img.shields.io/github/last-commit/zwanski2019/subtak)](https://github.com/zwanski2019/subtak/commits/main)
[![GitHub stars](https://img.shields.io/github/stars/zwanski2019/subtak?style=social)](https://github.com/zwanski2019/subtak/stargazers)

[Features](#features) • [Install](#install) • [Usage](#usage) • [How it works](#how-it-works) • [Contributing](#contributing)

![subtak --help](assets/demo.svg)

## Features

- **Full recursive CNAME chain resolution** (up to 10 hops) with **cycle detection**.
- **17 service fingerprints** with real-world "unclaimed" error strings: GitHub Pages, Heroku, Fastly, Shopify, Tumblr, WordPress.com, Surge.sh, Pantheon, Ghost.io, Readme.io, HubSpot, Zendesk, Cargo, Feedpress, Bitbucket Pages, AWS S3 / Elastic Beanstalk, Azure.
- **HTTP body verification** to separate a confirmed fingerprint from a false positive, over HTTPS first, then HTTP.
- **Dangling CNAME detection.** A chain that ends in NXDOMAIN is reported even when no provider matches.
- **Cloud IP tagging.** The final A/AAAA records are checked against representative AWS, Azure and GCP ranges (`☁` in the table).
- **Fast.** `ThreadPoolExecutor` with a thread-safe resolver per lookup; `--threads` to tune.
- **Readable output.** Colour-coded matrix, per-target provider notes for the hits, and a JSON report.

## Install

Python 3.9+. One-liner with [pipx](https://pipx.pypa.io) or [uv](https://docs.astral.sh/uv/):

```bash
pipx install git+https://github.com/zwanski2019/subtak
# or
uv tool install git+https://github.com/zwanski2019/subtak
```

Try it without installing:

```bash
uvx --from git+https://github.com/zwanski2019/subtak subtak --help
```

From source:

```bash
git clone https://github.com/zwanski2019/subtak
cd subtak
pip install "dnspython>=2.0" "httpx>=0.23,<0.28"
python3 subtak.py --help
```

httpx is pinned below 0.28 because subtak passes `proxies=` to `httpx.Client`, which httpx 0.28 removed.

## Usage

```bash
# Scan a list of subdomains
subtak --list subs.txt

# Scan 29 common prefixes (www, blog, dev, staging, api, docs, ...) of an apex domain
subtak --domain target.example

# Pipe straight from subfinder
subfinder -d target.example -silent | subtak --list /dev/stdin

# More threads, through Burp, custom report path
subtak --list subs.txt --threads 30 --proxy http://127.0.0.1:8080 --output report.json
```

| Flag | Default | Description |
|---|---|---|
| `--list FILE` | one of `--list` / `--domain` | File of subdomains, one per line. |
| `--domain DOMAIN` | one of `--list` / `--domain` | Apex domain; scans 29 common prefixes. |
| `--threads N` | `20` | Worker threads (also the HTTP connection limit). |
| `--proxy URL` | none | HTTP proxy for the verification requests, e.g. `http://127.0.0.1:8080`. |
| `--output FILE` | `subtak_results.json` | JSON report path. |

Timeouts: 3 s per DNS hop, 5 s per HTTP request. Feed it subdomains from `subfinder`, `amass` or `assetfinder` for best results.

### Verdicts

| Verdict | Meaning |
|---|---|
| `VULNERABLE` | Configured provider HTTP fingerprint matched. Reported confidence varies by provider (including MEDIUM); not proof of claimability. |
| `POTENTIAL` | Dangling CNAME (NXDOMAIN) or an unverified service match. |
| `SAFE` | No positive fingerprint verdict was produced. A service may still match, or DNS/HTTP checks may be incomplete. |

`VULNERABLE` is a verdict label, not a confidence level and not proof that a hostname is currently claimable. The separate `confidence` field comes from the provider fingerprint definition and may be `HIGH` or `MEDIUM` (for example, Tumblr and WordPress.com are configured as `MEDIUM`). Provider fingerprints can become stale, shared error pages can produce false positives, and service-specific prerequisites may apply. Confirm the provider's current claimability conditions using a domain you control or a documented, non-invasive check. Never register or configure a third-party hostname to test a suspected takeover.

`SAFE` means only that this scan did not produce a positive fingerprint verdict. The scanner initializes the verdict to `SAFE` and can return it when DNS resolution times out, when no CNAME fingerprint matches, or when an HTTP request fails to confirm a matched service. A supported service may therefore appear in `matched_service` while the verdict remains `SAFE`, and DNS/HTTP checks may be incomplete. Inspect `dns_status`, `matched_service`, `fingerprint_hit`, and the HTTP status alongside the verdict; a `SAFE` label is not evidence that no supported indicator exists.

Treat `POTENTIAL` as a lead that needs manual verification: provider error pages and DNS answers change, and fingerprints can be stale or shared by configurations that are not vulnerable.

### JSON report

One object per subdomain: `subdomain`, `cname_chain`, `dns_status` (`RESOLVED`, `NXDOMAIN` or `DNS_ERROR`), `a_records`, `cloud_ip`, `matched_service`, `http_status`, `fingerprint_hit`, `verdict`, `confidence`, `snippet` (first 100 characters of the body) and `guide` (provider note).

## How it works

1. **Resolve.** Follow CNAME records hop by hop with a fresh `dns.resolver.Resolver` per lookup (thread-safe), stopping at a cycle, NXDOMAIN, an error or 10 hops. If the chain resolves, collect the final A/AAAA records and tag cloud IPs.
2. **Match.** Compare the final CNAME target with each provider's CNAME patterns (for example `github\.io`, `herokudns\.com`, `s3\.amazonaws\.com`).
3. **Dangling check.** A chain ending in NXDOMAIN becomes `POTENTIAL`, with `HIGH` confidence if a provider matched and `MEDIUM` if not.
4. **Verify.** Fetch `https://` then `http://`, following redirects. If the provider's fingerprint string is in the body, the verdict becomes `VULNERABLE` (or `POTENTIAL` for providers marked unverified, such as Cargo).

The HTTP probe disables TLS certificate verification (`verify=False`). Treat HTTPS observations as content signals only; certificate identity is not validated by this scanner. Do not rely on it to establish endpoint authenticity on an untrusted network. The cloud CIDR list is representative, not complete.

## Legal

Run discovery and verification only for domains you own or are explicitly authorised to assess. A dangling CNAME or matching fingerprint is not permission to claim a hostname: do not register a third-party service, upload content or otherwise attempt a takeover as part of verification. Report suspected dangling records privately to the asset owner or through the authorised program.

## Contributing

Bug reports, fingerprint updates and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). For a fingerprint change, include the provider, sanitised DNS/CNAME evidence, the observed HTTP response, reproduction steps on an authorised test domain, and the expected versus actual verdict. Do not include customer data, credentials or unredacted private targets. Report security issues in subtak itself privately, as described in [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE) © Mohamed Zwanski ([zwanski.bio](https://zwanski.bio)), Zwanski Tech / Tinosoft Informatique

## More tools by [@zwanski2019](https://github.com/zwanski2019)

- [huntleash](https://github.com/zwanski2019/huntleash): scope firewall for AI hacking agents
- [forkgap](https://github.com/zwanski2019/forkgap): find the forks, branches and vendored copies a security fix never reached
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): variant analysis from a repository's own security-fix history
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh OAST correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification scanner
- [routez](https://github.com/zwanski2019/routez): concurrent API route and method fuzzer
