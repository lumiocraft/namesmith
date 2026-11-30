# lumio-dnsdoctor

**DNS lookup, propagation checks and email-hygiene audits. Zero dependencies.**

One Python file with its own DNS wire codec: query over UDP/53 or DNS-over-HTTPS, compare
answers across Google, Cloudflare and Quad9 in one shot, and audit a domain's MX, SPF and
DMARC health before you ship it. No dnspython, no dig, nothing to install.

```sh
curl -LO https://github.com/lumiocraft/lumio-dnsdoctor/releases/latest/download/lumio-dnsdoctor.pyz && chmod +x lumio-dnsdoctor.pyz
./lumio-dnsdoctor.pyz propagation example.com A   # needs only Python 3.9+
```

![dnsdoctor propagation check](docs/propagation.png)

![dnsdoctor email audit](docs/audit.png)

[![CI](https://github.com/lumiocraft/lumio-dnsdoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/lumio-dnsdoctor/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumiocraft/lumio-dnsdoctor)](https://github.com/lumiocraft/lumio-dnsdoctor/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org)

## Why dnsdoctor

Inspired by [doggo](https://github.com/mr-karan/doggo) (2.6k+ stars), the modern dig.
dnsdoctor keeps doggo's clean output and adds the checks you otherwise open three browser
tabs for: cross-resolver propagation and email authentication hygiene.

| | dig | doggo | lumio-dnsdoctor |
|---|---|---|---|
| DoH + UDP | UDP only | yes | yes |
| Cross-resolver propagation view | no | no | one command |
| MX/SPF/DMARC audit with fixes | no | no | one command |
| JSON output | no | yes | yes |
| Exit codes for CI | no | no | yes |
| Install | system package | binary | one Python file |

## Install

```sh
curl -LO https://github.com/lumiocraft/lumio-dnsdoctor/releases/latest/download/lumio-dnsdoctor.pyz
chmod +x lumio-dnsdoctor.pyz
```

Verify the download against the checksums published with the release:

```sh
curl -LO https://github.com/lumiocraft/lumio-dnsdoctor/releases/latest/download/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Or copy `dnsdoctor.py`. It is the whole program.

## Usage

```sh
dnsdoctor lookup example.com A                 # fast lookup via 8.8.8.8
dnsdoctor lookup example.com MX --resolver doh:https://dns.google/resolve
dnsdoctor lookup example.com A --resolver system
dnsdoctor propagation example.com A            # google vs cloudflare vs quad9
dnsdoctor audit yourdomain.com                 # MX, SPF, DMARC with fix hints
dnsdoctor audit yourdomain.com --strict        # exit 1 on any finding (CI)
dnsdoctor propagation example.com A --json
```

The audit checks for missing MX, missing or duplicate SPF (and include-count blowups),
missing DMARC, and `p=none` policies - each with a concrete fix. Propagation reports
per-resolver answers, TTLs and latency, and exits `1` while resolvers disagree, which makes
it a handy `watch` loop after a DNS change:

```sh
watch -n 30 'dnsdoctor propagation example.com A; exit 0'
```

Exit codes: `0` clean/consistent, `1` findings or disagreement, `2` usage/network errors.

## Development

```sh
python3 -m unittest discover -s tests   # 15 tests; live-DNS test self-skips offline
python3 scripts/make_demo.py            # regenerate docs/ captures (needs network)
```

The screenshots and GIF in `docs/` are renders of real `dnsdoctor` runs captured by
`scripts/make_demo.py` (propagation on kernel.org, audit on freebsd.org).

Contributions are welcome: open an issue first for anything bigger than a bug fix, keep the
tool dependency-free, and add a test with each change.

## License

MIT - see [LICENSE](LICENSE).
