#!/usr/bin/env python3
"""lumio-namesmith: DNS lookup, propagation and email-hygiene audits.

A pure-Python DNS client (wire codec included, no dnspython) that queries
over UDP/53 or DNS-over-HTTPS, compares answers across public resolvers, and
audits a domain's MX/SPF/DMARC/NS health. Standard library only, Python 3.9+.
"""
import argparse
import base64
import ipaddress
import json
import re
import os
import random
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request

VERSION = "1.1.0"

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
         "TXT": 16, "AAAA": 28, "DS": 43, "DNSKEY": 48}
TYPE_NAMES = {v: k for k, v in TYPES.items()}

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}

PUBLIC_RESOLVERS = [
    ("google", "8.8.8.8"),
    ("cloudflare", "1.1.1.1"),
    ("quad9", "9.9.9.9"),
]

DOH_PROVIDERS = [
    ("google-doh", "https://dns.google/resolve"),
    ("cloudflare-doh", "https://cloudflare-dns.com/dns-query"),
]


class DNSError(Exception):
    pass


# ------------------------------------------------------------------ wire codec

def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if hasattr(label, "encode") else label
        if isinstance(raw, str):
            raw = raw.encode("ascii")
        if len(raw) > 63:
            raise DNSError("label too long: %r" % label)
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def encode_query(name, qtype, txid=None, rd=True, edns=True):
    txid = txid if txid is not None else random.randint(0, 0xFFFF)
    flags = 0x0100 if rd else 0
    header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 1 if edns else 0)
    question = encode_name(name) + struct.pack(">HH", TYPES[qtype], 1)
    if edns:
        # OPT pseudo-RR: root name, type 41, 4096-byte payload, no options
        question += b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0)
    return txid, header + question


def decode_name(packet, offset, depth=0):
    if depth > 20:
        raise DNSError("compression pointer loop")
    labels = []
    jumped = False
    end = offset
    while True:
        if offset >= len(packet):
            raise DNSError("name runs past packet end")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise DNSError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end = offset + 2
            sub, _ = decode_name(packet, pointer, depth + 1)
            labels.append(sub)
            return ".".join(l for l in labels if l), end
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            return ".".join(labels), end
        offset += 1
        raw = packet[offset:offset + length].decode("ascii", "replace")
        try:
            labels.append(raw.encode("ascii").decode("idna"))
        except (UnicodeError, UnicodeDecodeError):
            labels.append(raw)
        offset += length
        if not jumped:
            end = offset


def decode_txt(data):
    texts = []
    i = 0
    while i < len(data):
        ln = data[i]
        if i + 1 + ln > len(data):
            raise DNSError("malformed TXT record (string overruns rdata)")
        texts.append(data[i + 1:i + 1 + ln].decode("utf-8", "replace"))
        i += 1 + ln
    return "".join(texts)


def parse_response(packet):
    if len(packet) < 12:
        raise DNSError("truncated DNS packet")
    txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", packet[:12])
    if not flags & 0x8000:
        raise DNSError("packet is not a response (QR flag unset)")
    rcode = flags & 0x0F
    truncated = bool(flags & 0x0200)
    offset = 12
    questions = []
    answers = []
    try:
        for _ in range(qd):
            qname, offset = decode_name(packet, offset)
            if offset + 4 > len(packet):
                raise DNSError("malformed packet (question overruns packet)")
            qtype, qclass = struct.unpack(">HH", packet[offset:offset + 4])
            offset += 4
            questions.append({"name": qname, "type": TYPE_NAMES.get(qtype, str(qtype))})
        for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
            for _ in range(count):
                name, offset = decode_name(packet, offset)
                if offset + 10 > len(packet):
                    raise DNSError("malformed packet (record header overruns packet)")
                rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", packet[offset:offset + 10])
                offset += 10
                rdata_off = offset
                if offset + rdlen > len(packet):
                    raise DNSError("malformed packet (rdata overruns packet)")
                rdata = packet[offset:offset + rdlen]
                offset += rdlen
                tname = TYPE_NAMES.get(rtype, str(rtype))
                if rtype == 1:
                    if rdlen != 4:
                        raise DNSError("malformed A record (rdlen %d, want 4)" % rdlen)
                    value = ".".join(str(b) for b in rdata)
                elif rtype == 28:
                    if rdlen != 16:
                        raise DNSError("malformed AAAA record (rdlen %d, want 16)" % rdlen)
                    value = str(ipaddress.IPv6Address(rdata))
                elif rtype in (2, 5, 12):
                    value, _ = decode_name(packet, rdata_off)
                elif rtype == 15:
                    if rdlen < 2:
                        raise DNSError("malformed MX record (rdlen %d < 2)" % rdlen)
                    pref = struct.unpack(">H", rdata[:2])[0]
                    host, _ = decode_name(packet, rdata_off + 2)
                    value = "%d %s" % (pref, host)
                elif rtype == 16:
                    value = decode_txt(rdata)
                elif rtype == 6:
                    mname, p = decode_name(packet, rdata_off)
                    rname, p = decode_name(packet, p)
                    serial = struct.unpack(">I", packet[p:p + 4])[0] if p + 4 <= len(packet) else 0
                    value = "%s %s serial=%d" % (mname, rname, serial)
                elif rtype == 41:
                    value = "(EDNS OPT)"
                else:
                    value = base64.b16encode(rdata).decode()[:64]
                answers.append({"section": section, "name": name, "type": tname,
                                "ttl": ttl, "value": value})
    except (struct.error, IndexError) as exc:
        raise DNSError("malformed DNS packet: %s" % exc)
    return {"id": txid, "rcode": rcode, "rcode_name": RCODES.get(rcode, str(rcode)),
            "truncated": truncated, "questions": questions, "records": answers}


# ------------------------------------------------------------------ transports

def _validate_wire(result, txid, server, name, qtype):
    """Reject spoofable or ambiguous responses before they can be reported.

    A truncated (TC) answer is incomplete by definition; dnspython/dig follow
    up with TCP, namesmith fails the lookup as indeterminate instead.
    """
    if result["id"] != txid:
        raise DNSError("txid mismatch from %s" % server)
    if result.get("truncated"):
        raise DNSError("answer from %s is truncated (TC flag set); UDP result "
                       "is incomplete - use doh:URL instead" % server)
    questions = result.get("questions") or []
    if not questions:
        raise DNSError("response from %s carries no question section" % server)
    want_name = name.rstrip(".").lower()
    q0 = questions[0]
    if q0["name"].rstrip(".").lower() != want_name or q0["type"] != qtype:
        raise DNSError("question mismatch from %s: asked %s %s, answered %s %s"
                       % (server, name, qtype, q0["name"], q0["type"]))


def query_udp(name, qtype, server, timeout=4.0):
    """UDP with EDNS0; rejects wrong-source replies, non-responses, truncated
    answers and question mismatches: a partial result is an error, not data."""
    txid, packet = encode_query(name, qtype)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    start = time.monotonic()
    try:
        sock.sendto(packet, (server, 53))
        data, addr = sock.recvfrom(4096)
    except OSError as exc:
        raise DNSError("udp %s: %s" % (server, exc))
    finally:
        sock.close()
    ms = (time.monotonic() - start) * 1000.0
    if addr[0] != server:
        raise DNSError("response from unexpected source %s (queried %s)"
                       % (addr[0], server))
    result = parse_response(data)
    _validate_wire(result, txid, server, name, qtype)
    result["ms"] = ms
    result["server"] = server
    return result


def query_doh(name, qtype, provider_url, timeout=6.0):
    params = urllib.parse.urlencode({"name": name, "type": qtype})
    req = urllib.request.Request(provider_url + "?" + params,
                                 headers={"Accept": "application/dns-json",
                                          "User-Agent": "lumio-namesmith/" + VERSION})
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode())
    except Exception as exc:
        raise DNSError("doh %s: %s" % (provider_url, exc))
    ms = (time.monotonic() - start) * 1000.0
    records = []
    for section, key in (("answer", "Answer"), ("authority", "Authority")):
        for rec in payload.get(key, []) or []:
            records.append({"section": section, "name": rec.get("name", "").rstrip("."),
                            "type": TYPE_NAMES.get(rec.get("type"), str(rec.get("type"))),
                            "ttl": rec.get("TTL", 0), "value": str(rec.get("data", ""))})
    return {"id": None, "rcode": payload.get("Status", 0),
            "rcode_name": RCODES.get(payload.get("Status", 0), "?"),
            "questions": [], "records": records, "ms": ms, "server": provider_url}


def resolve(name, qtype, resolver=None, timeout=4.0):
    """resolver: None (system), 'udp:8.8.8.8', 'doh:<url>'"""
    if resolver is None:
        # getaddrinfo answers address lookups only; other qtypes need udp:/doh:
        if qtype not in ("A", "AAAA"):
            raise DNSError("the system resolver can only answer A/AAAA queries; "
                           "use udp:IP or doh:URL for %s" % qtype)
        start = time.monotonic()
        try:
            infos = socket.getaddrinfo(name, None)
        except OSError as exc:
            raise DNSError("system resolver lookup of %s failed: %s" % (name, exc))
        addrs = sorted({ai[4][0] for ai in infos})
        want_v6 = qtype == "AAAA"
        addrs = [a for a in addrs if (":" in a) == want_v6]
        return {"id": None, "rcode": 0, "rcode_name": "NOERROR", "questions": [],
                "records": [{"section": "answer", "name": name,
                             "type": qtype, "ttl": 0,
                             "value": a} for a in addrs],
                "ms": (time.monotonic() - start) * 1000.0, "server": "system"}
    if resolver.startswith("udp:"):
        return query_udp(name, qtype, resolver[4:], timeout)
    if resolver.startswith("doh:"):
        return query_doh(name, qtype, resolver[4:], timeout)
    raise DNSError("unknown resolver %r" % resolver)


# ------------------------------------------------------------------ audits

def find_records(records, rtype, name_suffix=None):
    out = []
    for r in records:
        if r["type"] != rtype or r["section"] != "answer":
            continue
        if name_suffix and not r["name"].rstrip(".").endswith(name_suffix):
            continue
        out.append(r)
    return out


def _require_determinate(res, what):
    """Only NOERROR/NODATA and NXDOMAIN mean the record truly is (not) there.

    SERVFAIL, REFUSED, timeouts etc. say nothing about the record, so treating
    them as "absent" would misreport a working setup as broken.
    """
    if res["rcode"] not in (0, 3):
        raise DNSError("%s lookup is indeterminate: %s" % (what, res["rcode_name"]))


def audit_email(domain, resolver, timeout, fetch=resolve):
    """Basic MX/SPF/DMARC checks (not a deliverability/security audit).

    fetch is injectable for tests.
    """
    findings = []

    mx_res = fetch(domain, "MX", resolver, timeout)
    _require_determinate(mx_res, "MX for %s" % domain)
    mx = find_records(mx_res["records"], "MX")
    if not mx:
        findings.append(("high", "no MX records",
                         "the domain cannot receive email (or uses A fallback)",
                         "add MX records pointing at your mail provider"))
    txt_res = fetch(domain, "TXT", resolver, timeout)
    _require_determinate(txt_res, "TXT for %s" % domain)
    txts = [r["value"] for r in find_records(txt_res["records"], "TXT")]
    spfs = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spfs:
        findings.append(("medium", "no SPF record",
                         "receivers cannot tell authorized senders from forgeries",
                         "publish a TXT record starting with v=spf1"))
    elif len(spfs) > 1:
        findings.append(("medium", "multiple SPF records (%d)" % len(spfs),
                         "RFC 7208 allows exactly one; receivers may fail both",
                         "merge all mechanisms into one v=spf1 record"))
    else:
        mechanisms = spfs[0].lower().split()
        if "+all" in mechanisms:
            findings.append(("high", "SPF ends with +all",
                             "the record authorizes every host on the internet",
                             "replace +all with -all (or ~all during rollout)"))
        elif "redirect=" not in spfs[0] and spfs[0].count("include:") > 10:
            findings.append(("low", "SPF has many includes",
                             "more than 10 include: mechanisms can exceed the "
                             "SPF 10-lookup limit (this check does not follow "
                             "redirect chains or nested lookups)",
                             "flatten or split the SPF record"))
    dmarc_res = fetch("_dmarc." + domain, "TXT", resolver, timeout)
    _require_determinate(dmarc_res, "DMARC for %s" % domain)
    dmarcs = [r["value"] for r in find_records(dmarc_res["records"], "TXT")
              if r["value"].lower().startswith("v=dmarc1")]
    if not dmarcs:
        findings.append(("medium", "no DMARC record",
                         "receivers get no policy for failed SPF/DKIM mail",
                         "publish _dmarc TXT with v=DMARC1; p=quarantine or p=reject"))
    elif re.search(r"\bp\s*=\s*none\b", dmarcs[0], re.I):
        findings.append(("low", "DMARC policy is p=none",
                         "monitoring only; spoofed mail is still delivered",
                         "move to p=quarantine then p=reject once reports look clean"))
    return findings, {"mx": [r["value"] for r in mx], "spf": spfs, "dmarc": dmarcs}


def audit_propagation(name, qtype, timeout, fetch=resolve):
    """Query every public resolver; report per-resolver answers and agreement."""
    seen = {}
    per_resolver = []
    errors = []
    for label, server in PUBLIC_RESOLVERS:
        try:
            res = fetch(name, qtype, "udp:" + server, timeout)
            if res["rcode"] not in (0, 3):
                # an error rcode is a failed measurement, not a differing answer
                raise DNSError("%s (error rcode - measurement indeterminate)"
                               % res["rcode_name"])
            vals = sorted(r["value"] for r in find_records(res["records"], qtype))
            ttls = sorted(r["ttl"] for r in find_records(res["records"], qtype))
            per_resolver.append({"resolver": label, "server": server,
                                 "answers": vals, "ttls": ttls,
                                 "ms": round(res["ms"], 1),
                                 "rcode": res["rcode_name"]})
            seen.setdefault((res["rcode"], tuple(vals)), []).append(label)
        except DNSError as exc:
            errors.append("%s: %s" % (label, exc))
            per_resolver.append({"resolver": label, "server": server,
                                 "answers": None, "error": str(exc)})
    # any failed measurement means agreement cannot be confirmed; resolvers
    # must agree on rcode (NOERROR vs NXDOMAIN is real disagreement) and answers
    consistent = not errors and len(seen) <= 1
    return {"consistent": consistent, "resolvers": per_resolver, "errors": errors}


# ------------------------------------------------------------------ output

class Palette:
    def __init__(self, enabled):
        self.enabled = enabled

    def _w(self, code, t):
        return "\x1b[%sm%s\x1b[0m" % (code, t) if self.enabled else t

    def red(self, t): return self._w("31", t)
    def yellow(self, t): return self._w("33", t)
    def green(self, t): return self._w("32", t)
    def accent(self, t): return self._w("1;33", t)
    def dim(self, t): return self._w("90", t)
    def bold(self, t): return self._w("1", t)


def fmt_records(res, pal, limit=12):
    lines = []
    answers = [r for r in res["records"] if r["section"] == "answer"]
    if not answers:
        lines.append(pal.dim("  (no %s answers - %s)" % ("matching", res["rcode_name"])))
    for r in answers[:limit]:
        lines.append("  %-6s %-6s %s" % (r["type"], "ttl=%d" % r["ttl"], pal.accent(r["value"])))
    return lines


# ------------------------------------------------------------------ cli

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="namesmith",
        description="DNS lookup, propagation checks and email-hygiene audits. "
                    "Pure Python, no dependencies.")
    p.add_argument("--version", action="version", version="namesmith " + VERSION)
    p.add_argument("--timeout", type=float, default=4.0)
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-color", dest="color", action="store_false")
    sub = p.add_subparsers(dest="command", required=True)

    lp = sub.add_parser("lookup", help="resolve NAME TYPE [against one resolver]")
    lp.add_argument("name")
    lp.add_argument("type", default="A", nargs="?",
                    choices=sorted(TYPES), metavar="TYPE")
    lp.add_argument("--resolver", default="udp:8.8.8.8",
                    help="udp:IP, doh:URL or 'system' (default: udp:8.8.8.8)")

    pp = sub.add_parser("propagation", help="compare answers across public resolvers")
    pp.add_argument("name")
    pp.add_argument("type", default="A", nargs="?", choices=sorted(TYPES), metavar="TYPE")

    ap = sub.add_parser("audit", help="basic email checks (MX, SPF, DMARC)")
    ap.add_argument("domain")
    ap.add_argument("--resolver", default="udp:8.8.8.8")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 if any finding (default: only on high)")

    args = p.parse_args(argv)
    tty = sys.stdout.isatty() if hasattr(sys.stdout, "isatty") else False
    pal = Palette(args.color and (tty or os.environ.get("NAMESMITH_FORCE_COLOR") == "1"))

    try:
        if args.command == "lookup":
            resolver = None if args.resolver == "system" else args.resolver
            res = resolve(args.name, args.type, resolver, args.timeout)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(pal.bold("%s %s" % (args.name, args.type)) +
                      pal.dim("  via %s in %.0fms" % (res["server"], res["ms"])))
                print("\n".join(fmt_records(res, pal)))
            if res["rcode"] == 0:
                return 0
            if res["rcode"] == 3:
                return 1  # NXDOMAIN: the name does not exist
            print("namesmith: lookup indeterminate: %s from %s"
                  % (res["rcode_name"], res["server"]), file=sys.stderr)
            return 2

        if args.command == "propagation":
            report = audit_propagation(args.name, args.type, args.timeout)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(pal.bold("propagation: %s %s" % (args.name, args.type)))
                for r in report["resolvers"]:
                    if r["answers"] is None:
                        print("  %-12s %s" % (r["resolver"], pal.red(r["error"])))
                    else:
                        ans = ", ".join(r["answers"]) or pal.dim("(no records)")
                        note = "" if r["rcode"] == "NOERROR" else " " + pal.yellow(r["rcode"])
                        print("  %-12s %-18s %s %s%s" % (
                            r["resolver"], pal.dim("%.0fms" % r["ms"]), ans,
                            pal.dim("ttl %s" % ("/".join(map(str, r["ttls"])) or "-")),
                            note))
                if report["errors"]:
                    print(pal.yellow("incomplete") + pal.dim(
                        " - %d resolver(s) failed; agreement cannot be confirmed"
                        % len(report["errors"])))
                elif report["consistent"]:
                    print(pal.green("consistent") + pal.dim(" - all resolvers agree"))
                else:
                    print(pal.yellow("inconsistent") +
                          pal.dim(" - resolvers disagree (propagation in progress?)"))
            if report["errors"]:
                return 2  # partial measurement is indeterminate
            return 0 if report["consistent"] else 1

        if args.command == "audit":
            resolver = None if args.resolver == "system" else args.resolver
            findings, facts = audit_email(args.domain, resolver, args.timeout)
            if args.json:
                print(json.dumps({"domain": args.domain, "facts": facts,
                                  "findings": [{"severity": s, "title": t,
                                                "detail": d, "fix": f}
                                               for s, t, d, f in findings]}, indent=2))
            else:
                print(pal.bold("namesmith audit: %s" % args.domain))
                print(pal.dim("MX: %s" % (", ".join(facts["mx"]) or "none")))
                print(pal.dim("SPF: %s" % (facts["spf"][0][:80] if facts["spf"] else "none")))
                print(pal.dim("DMARC: %s" % (facts["dmarc"][0][:80] if facts["dmarc"] else "none")))
                print("")
                if not findings:
                    print(pal.green("basic MX/SPF/DMARC checks passed"))
                    print(pal.dim("not a deliverability or security all-clear: DKIM, "
                                  "MTA-STS and TLS-RPT are not checked, and SPF lookup "
                                  "analysis counts include: directives without following "
                                  "redirect chains"))
                for sev, title, detail, fix in findings:
                    tag = {"high": pal.red("[HIGH]  "), "medium": pal.yellow("[MED]   "),
                           "low": pal.dim("[LOW]   ")}[sev]
                    print("  %s %s" % (tag, title))
                    print("           %s" % pal.dim(detail))
                    print("           fix: %s" % fix)
            if any(s == "high" for s, *_ in findings):
                return 1
            if args.strict and findings:
                return 1
            return 0
    except DNSError as exc:
        print("namesmith: %s" % exc, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
