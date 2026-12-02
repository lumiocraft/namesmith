# namesmith

**DNS lookup, propagation checks and basic email-record checks. Zero dependencies.**

One Python file with its own DNS wire codec: query over UDP/53 or DNS-over-HTTPS, compare
answers across Google, Cloudflare and Quad9 in one shot, and sanity-check a domain's MX,
SPF and DMARC records before you ship it. No dnspython, no dig, nothing to install.

```sh
curl -LO https://raw.githubusercontent.com/lumiocraft/namesmith/main/namesmith.py && chmod +x namesmith.py
./namesmith.py propagation example.com A   # needs only Python 3.9+
```

**1. The question: what does this domain say?**

![namesmith lookup of A, MX and TXT records](docs/1-lookup.png)

**2. Check that every resolver agrees**

![namesmith propagation check](docs/propagation.png)

**3. Check the email records and get fixes**

![namesmith email audit](docs/audit.png)

[![CI](https://github.com/lumiocraft/namesmith/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/namesmith/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumiocraft/namesmith?color=d97706)](https://github.com/lumiocraft/namesmith/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-d97706.svg)](https://www.python.org)

## Why namesmith

Inspired by [doggo](https://github.com/mr-karan/doggo) (2.6k+ stars), the modern dig.
namesmith keeps doggo's clean output and adds the checks you otherwise open three browser
tabs for: cross-resolver propagation and basic email-record presence.

| | dig | doggo | namesmith |
|---|---|---|---|
| DoH + UDP | UDP only | yes | yes |
| Cross-resolver propagation view | no | no | one command |
| Basic MX/SPF/DMARC checks with fixes | no | no | one command |
| JSON output | no | yes | yes |
| Exit codes for CI | no | no | yes |
| Install | system package | binary | one Python file |

## Install

```sh
curl -LO https://raw.githubusercontent.com/lumiocraft/namesmith/main/namesmith.py
chmod +x namesmith.py
```

Verify the download against the checksums published with the release:

```sh
curl -LO https://github.com/lumiocraft/namesmith/releases/latest/download/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Or copy `namesmith.py`. It is the whole program.

## Usage

```sh
namesmith lookup example.com A                 # fast lookup via 8.8.8.8
namesmith lookup example.com MX --resolver doh:https://dns.google/resolve
namesmith lookup example.com A --resolver system
namesmith propagation example.com A            # google vs cloudflare vs quad9
namesmith audit yourdomain.com                 # basic MX/SPF/DMARC checks
namesmith audit yourdomain.com --strict        # exit 1 on any finding (CI)
namesmith propagation example.com A --json
```

The audit checks for missing MX, missing or duplicate SPF (and include-count blowups),
missing DMARC, `p=none` policies, and an SPF record ending in `+all` - each with a concrete
fix. Propagation reports per-resolver answers, TTLs and latency, and exits `1` while
resolvers disagree, which makes it a handy `watch` loop after a DNS change:

```sh
watch -n 30 'namesmith propagation example.com A; exit 0'
```

Exit codes: `0` clean/consistent, `1` findings or disagreement, `2` usage, network or
indeterminate results (timeouts, SERVFAIL/REFUSED rcodes, truncated UDP answers, a failed
propagation resolver).

## Scope and limits

- **The audit is basic presence-and-policy checks on MX, SPF and DMARC, not a
  deliverability or security all-clear.** DKIM, MTA-STS and TLS-RPT are not checked, and
  SPF lookup analysis counts `include:` directives without following `redirect=` chains or
  nested lookups. Records are judged only when the resolver answers NOERROR or NXDOMAIN;
  SERVFAIL, REFUSED and other error rcodes abort the audit as indeterminate (exit 2)
  instead of being misreported as absent records.
- **Propagation requires every resolver to answer.** If any of the three resolvers fails
  or answers with an error rcode (SERVFAIL, REFUSED, ...), the verdict is "incomplete"
  (exit 2), never "consistent" or "inconsistent": an error rcode is a failed measurement,
  not a differing answer. Agreement means the same rcode and the same answer set at all
  three resolvers, so NXDOMAIN at one resolver and NODATA at another is a real
  disagreement (exit 1).
- **Truncated UDP answers (TC flag) fail as indeterminate.** EDNS0 raises the size limit
  but some answers still truncate; dnspython/dig retry over TCP, namesmith reports exit 2
  and suggests `doh:` instead of presenting a partial answer.
- **Wire validation:** replies from a different source address, packets without the QR
  response bit, question mismatches, and malformed record data (bad rdlen, TXT overruns)
  are all rejected as errors rather than parsed optimistically.
- **The system resolver (`--resolver system`) answers A/AAAA queries only** via
  `getaddrinfo`; other record types need `udp:IP` or `doh:URL`, and system failures are
  indeterminate (exit 2).

## Development

```sh
python3 -m unittest discover -s tests   # 31 tests; live-DNS test self-skips offline
python3 scripts/make_demo.py            # regenerate docs/ captures (needs network)
```

The screenshots and GIF in `docs/` are renders of real `namesmith` runs captured by
`scripts/make_demo.py` (propagation on kernel.org, audit on freebsd.org).

Contributions are welcome: open an issue first for anything bigger than a bug fix, keep the
tool dependency-free, and add a test with each change.

## License

MIT - see [LICENSE](LICENSE).

---

Made by Lumiocraft - https://github.com/lumiocraft
