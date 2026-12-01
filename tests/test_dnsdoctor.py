import os
import re
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dnsdoctor


def build_response(name="example.com", qtype="A", answers=(), rcode=0):
    """Craft a real DNS response packet for parser tests."""
    txid, query = dnsdoctor.encode_query(name, qtype, txid=0x1234, edns=False)
    qd = 1
    header = struct.pack(">HHHHHH", 0x1234, 0x8180 | rcode, qd, len(answers), 0, 0)
    question = query[12:]
    body = b""
    for rtype, ttl, value in answers:
        rname = b"\xc0\x0c"  # pointer to the question name
        if rtype == "A":
            rdata = bytes(int(p) for p in value.split("."))
        elif rtype == "TXT":
            raw = value.encode()
            rdata = bytes([len(raw)]) + raw
        elif rtype == "MX":
            pref, host = value.split(" ", 1)
            rdata = struct.pack(">H", int(pref)) + dnsdoctor.encode_name(host)
        elif rtype in ("NS", "CNAME"):
            rdata = dnsdoctor.encode_name(value)
        else:
            rdata = b""
        body += rname + struct.pack(">HHIH", dnsdoctor.TYPES[rtype], 1, ttl, len(rdata)) + rdata
    return header + question + body


class TestWireCodec(unittest.TestCase):
    def test_encode_query_shape(self):
        txid, packet = dnsdoctor.encode_query("example.com", "A", txid=42, edns=False)
        self.assertEqual(txid, 42)
        self.assertEqual(struct.unpack(">H", packet[:2])[0], 42)
        self.assertIn(b"\x07example\x03com\x00", packet)
        self.assertEqual(struct.unpack(">HH", packet[-4:]), (1, 1))

    def test_encode_query_edns_opt(self):
        txid, packet = dnsdoctor.encode_query("example.com", "A", txid=42)
        # arcount = 1 and a trailing OPT pseudo-RR (type 41, payload 4096)
        self.assertEqual(struct.unpack(">H", packet[10:12])[0], 1)
        self.assertEqual(struct.unpack(">HHIH", packet[-10:]), (41, 4096, 0, 0))

    def test_decode_name_with_pointer(self):
        packet = build_response(answers=[("A", 300, "93.184.216.34")])
        res = dnsdoctor.parse_response(packet)
        self.assertEqual(res["id"], 0x1234)
        self.assertEqual(res["rcode_name"], "NOERROR")
        a = res["records"][0]
        self.assertEqual(a["name"], "example.com")
        self.assertEqual(a["type"], "A")
        self.assertEqual(a["ttl"], 300)
        self.assertEqual(a["value"], "93.184.216.34")

    def test_parse_txt_and_mx(self):
        packet = build_response(qtype="TXT", answers=[
            ("TXT", 60, "v=spf1 include:_spf.example.net -all")])
        res = dnsdoctor.parse_response(packet)
        self.assertEqual(res["records"][0]["value"], "v=spf1 include:_spf.example.net -all")
        packet = build_response(qtype="MX", answers=[("MX", 60, "10 mail.example.com")])
        res = dnsdoctor.parse_response(packet)
        self.assertEqual(res["records"][0]["value"], "10 mail.example.com")

    def test_nxdomain(self):
        packet = build_response(rcode=3)
        res = dnsdoctor.parse_response(packet)
        self.assertEqual(res["rcode_name"], "NXDOMAIN")

    def test_truncated_raises(self):
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor.parse_response(b"\x00\x01\x02")

    def test_pointer_loop_raises(self):
        # name that points at itself
        packet = b"\x00" * 12 + b"\xc0\x0c" + struct.pack(">HH", 1, 1)
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor.decode_name(packet, 12)


def fake_resolver_factory(mx=(), spf=(), dmarc=()):
    def fetch(name, qtype, resolver, timeout):
        records = []
        if qtype == "MX":
            records = [{"section": "answer", "name": name, "type": "MX",
                        "ttl": 300, "value": v} for v in mx]
        elif qtype == "TXT" and name.startswith("_dmarc."):
            records = [{"section": "answer", "name": name, "type": "TXT",
                        "ttl": 300, "value": v} for v in dmarc]
        elif qtype == "TXT":
            records = [{"section": "answer", "name": name, "type": "TXT",
                        "ttl": 300, "value": v} for v in spf]
        return {"rcode": 0, "rcode_name": "NOERROR", "records": records,
                "ms": 1.0, "server": "fake", "questions": [], "id": 0}
    return fetch


class TestEmailAudit(unittest.TestCase):
    def test_healthy_domain(self):
        fetch = fake_resolver_factory(
            mx=["10 mail.example.com"],
            spf=["v=spf1 include:_spf.example.net -all"],
            dmarc=["v=DMARC1; p=reject; rua=mailto:d@example.com"])
        findings, facts = dnsdoctor.audit_email("example.com", None, 1, fetch)
        self.assertEqual(findings, [])
        self.assertEqual(facts["mx"], ["10 mail.example.com"])

    def test_bare_domain_flags_everything(self):
        fetch = fake_resolver_factory()
        findings, _ = dnsdoctor.audit_email("example.com", None, 1, fetch)
        titles = [t for _, t, _, _ in findings]
        self.assertIn("no MX records", titles)
        self.assertIn("no SPF record", titles)
        self.assertIn("no DMARC record", titles)
        self.assertTrue(any(s == "high" for s, *_ in findings))

    def test_double_spf_and_p_none(self):
        fetch = fake_resolver_factory(
            mx=["10 mail.example.com"],
            spf=["v=spf1 a -all", "v=spf1 mx -all"],
            dmarc=["v=DMARC1; p=none"])
        findings, _ = dnsdoctor.audit_email("example.com", None, 1, fetch)
        titles = " ".join(t for _, t, _, _ in findings)
        self.assertIn("multiple SPF", titles)
        self.assertIn("p=none", titles)


class TestPropagation(unittest.TestCase):
    def test_consistent(self):
        def fetch(name, qtype, resolver, timeout):
            return {"rcode": 0, "rcode_name": "NOERROR", "questions": [], "id": 0,
                    "records": [{"section": "answer", "name": name, "type": "A",
                                 "ttl": 300, "value": "1.2.3.4"}],
                    "ms": 5.0, "server": resolver}
        report = dnsdoctor.audit_propagation("example.com", "A", 1, fetch)
        self.assertTrue(report["consistent"])
        self.assertEqual(len(report["resolvers"]), 3)

    def test_inconsistent_and_error(self):
        calls = {"n": 0}
        def fetch(name, qtype, resolver, timeout):
            calls["n"] += 1
            if calls["n"] == 2:
                raise dnsdoctor.DNSError("timeout")
            val = "1.2.3.4" if calls["n"] == 1 else "5.6.7.8"
            return {"rcode": 0, "rcode_name": "NOERROR", "questions": [], "id": 0,
                    "records": [{"section": "answer", "name": name, "type": "A",
                                 "ttl": 300, "value": val}],
                    "ms": 5.0, "server": resolver}
        report = dnsdoctor.audit_propagation("example.com", "A", 1, fetch)
        self.assertFalse(report["consistent"])
        self.assertEqual(len(report["errors"]), 1)


class TestCliOffline(unittest.TestCase):
    def test_find_records_filter(self):
        recs = [{"section": "answer", "name": "a.com", "type": "A", "ttl": 1, "value": "x"},
                {"section": "authority", "name": "a.com", "type": "A", "ttl": 1, "value": "y"}]
        self.assertEqual(len(dnsdoctor.find_records(recs, "A")), 1)

    def test_render_helpers(self):
        pal = dnsdoctor.Palette(True)
        self.assertEqual(pal.red("x"), "\x1b[31mx\x1b[0m")
        res = {"rcode_name": "NXDOMAIN", "records": []}
        lines = dnsdoctor.fmt_records(res, pal)
        self.assertIn("NXDOMAIN", lines[0])



class TestResponseValidation(unittest.TestCase):
    """Malformed, truncated or spoofable packets must never become answers."""

    def test_qr_unset_rejected(self):
        # a raw query packet is not a response
        _txid, query = dnsdoctor.encode_query("example.com", "A",
                                              txid=0x1234, edns=False)
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor.parse_response(query)

    def test_tc_flag_marked_and_rejected(self):
        packet = build_response(answers=[("A", 300, "1.2.3.4")])
        flags = struct.unpack(">H", packet[2:4])[0] | 0x0200
        packet = packet[:2] + struct.pack(">H", flags) + packet[4:]
        res = dnsdoctor.parse_response(packet)
        self.assertTrue(res["truncated"])
        with self.assertRaises(dnsdoctor.DNSError) as ctx:
            dnsdoctor._validate_wire(res, 0x1234, "8.8.8.8", "example.com", "A")
        self.assertIn("truncated", str(ctx.exception))

    def test_malformed_a_rdlen_rejected(self):
        _txid, query = dnsdoctor.encode_query("example.com", "A",
                                              txid=0x1234, edns=False)
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        rdata = b"\x01\x02\x03\x04\x05"  # A record with rdlen 5
        body = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, len(rdata)) + rdata
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor.parse_response(header + query[12:] + body)

    def test_rdata_overrun_rejected(self):
        _txid, query = dnsdoctor.encode_query("example.com", "A",
                                              txid=0x1234, edns=False)
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        # rdlen claims 10 bytes, packet carries 2
        body = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 10) + b"\x01\x02"
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor.parse_response(header + query[12:] + body)

    def test_txt_string_overrun_rejected(self):
        _txid, query = dnsdoctor.encode_query("example.com", "TXT",
                                              txid=0x1234, edns=False)
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        rdata = bytes([20]) + b"short"  # length octet overruns rdata
        body = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor.parse_response(header + query[12:] + body)

    def test_validate_wire_mismatches(self):
        good = {"id": 0x1234, "rcode": 0, "rcode_name": "NOERROR",
                "truncated": False,
                "questions": [{"name": "example.com", "type": "A"}],
                "records": []}
        bad_id = dict(good, id=0x9999)
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor._validate_wire(bad_id, 0x1234, "8.8.8.8", "example.com", "A")
        bad_q = dict(good, questions=[{"name": "other.com", "type": "A"}])
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor._validate_wire(bad_q, 0x1234, "8.8.8.8", "example.com", "A")
        bad_t = dict(good, questions=[{"name": "example.com", "type": "MX"}])
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor._validate_wire(bad_t, 0x1234, "8.8.8.8", "example.com", "A")
        no_q = dict(good, questions=[])
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor._validate_wire(no_q, 0x1234, "8.8.8.8", "example.com", "A")
        dnsdoctor._validate_wire(good, 0x1234, "8.8.8.8", "example.com", "A")

    def test_system_resolver_rejects_non_address_types(self):
        for t in ("MX", "TXT", "NS", "CNAME"):
            with self.assertRaises(dnsdoctor.DNSError) as ctx:
                dnsdoctor.resolve("example.com", t, None, 0.5)
            self.assertIn("A/AAAA", str(ctx.exception))


class TestEmailAuditIndeterminate(unittest.TestCase):
    def test_servfail_is_indeterminate_not_absence(self):
        def fetch(name, qtype, resolver, timeout):
            return {"rcode": 2, "rcode_name": "SERVFAIL", "records": [],
                    "ms": 1.0, "server": "fake", "questions": [], "id": 0}
        with self.assertRaises(dnsdoctor.DNSError):
            dnsdoctor.audit_email("example.com", None, 1, fetch)

    def test_spf_plus_all_is_high(self):
        fetch = fake_resolver_factory(mx=["10 mail.example.com"],
                                      spf=["v=spf1 +all"],
                                      dmarc=["v=DMARC1; p=reject"])
        findings, _ = dnsdoctor.audit_email("example.com", None, 1, fetch)
        self.assertIn(("high", "SPF ends with +all"),
                      [(s, t) for s, t, _, _ in findings])

    def test_dmarc_p_none_case_insensitive_and_sp_none_not_matched(self):
        fetch = fake_resolver_factory(mx=["10 m"], spf=["v=spf1 -all"],
                                      dmarc=["v=DMARC1; P=NONE"])
        findings, _ = dnsdoctor.audit_email("example.com", None, 1, fetch)
        self.assertTrue(any("p=none" in t for _, t, _, _ in findings))
        fetch2 = fake_resolver_factory(mx=["10 m"], spf=["v=spf1 -all"],
                                       dmarc=["v=DMARC1; p=reject; sp=none"])
        findings2, _ = dnsdoctor.audit_email("example.com", None, 1, fetch2)
        self.assertFalse(any("p=none" in t for _, t, _, _ in findings2))


class TestPropagationFailures(unittest.TestCase):
    def test_all_resolvers_fail_is_not_consistent(self):
        def fetch(name, qtype, resolver, timeout):
            raise dnsdoctor.DNSError("timeout")
        report = dnsdoctor.audit_propagation("example.com", "A", 1, fetch)
        self.assertFalse(report["consistent"])
        self.assertEqual(len(report["errors"]), 3)

    def test_partial_failure_prevents_all_agree(self):
        calls = {"n": 0}
        def fetch(name, qtype, resolver, timeout):
            calls["n"] += 1
            if calls["n"] == 1:
                raise dnsdoctor.DNSError("timeout")
            return {"rcode": 0, "rcode_name": "NOERROR", "questions": [], "id": 0,
                    "records": [{"section": "answer", "name": name, "type": "A",
                                 "ttl": 300, "value": "1.2.3.4"}],
                    "ms": 5.0, "server": resolver}
        report = dnsdoctor.audit_propagation("example.com", "A", 1, fetch)
        self.assertFalse(report["consistent"])  # answers agree, one resolver failed
        self.assertEqual(len(report["errors"]), 1)

    def test_rcode_difference_breaks_agreement(self):
        calls = {"n": 0}
        def fetch(name, qtype, resolver, timeout):
            calls["n"] += 1
            rc = 3 if calls["n"] == 1 else 0
            return {"rcode": rc, "rcode_name": dnsdoctor.RCODES[rc],
                    "questions": [], "id": 0, "records": [],
                    "ms": 5.0, "server": resolver}
        report = dnsdoctor.audit_propagation("example.com", "A", 1, fetch)
        self.assertFalse(report["consistent"])  # NXDOMAIN vs NODATA is not agreement


class TestPropagationErrorRcodes(unittest.TestCase):
    def test_servfail_vs_noerror_is_indeterminate_not_disagreement(self):
        calls = {"n": 0}
        def fetch(name, qtype, resolver, timeout):
            calls["n"] += 1
            rc = 2 if calls["n"] == 1 else 0  # SERVFAIL, then NOERROR
            recs = [] if rc else [{"section": "answer", "name": name, "type": "A",
                                   "ttl": 300, "value": "1.2.3.4"}]
            return {"rcode": rc, "rcode_name": dnsdoctor.RCODES[rc],
                    "questions": [], "id": 0, "records": recs,
                    "ms": 5.0, "server": resolver}
        report = dnsdoctor.audit_propagation("example.com", "A", 1, fetch)
        self.assertFalse(report["consistent"])
        self.assertEqual(len(report["errors"]), 1)  # failed measurement, not a vote
        self.assertIn("SERVFAIL", report["errors"][0])

    def test_nxdomain_vs_noerror_remains_real_disagreement(self):
        calls = {"n": 0}
        def fetch(name, qtype, resolver, timeout):
            calls["n"] += 1
            rc = 3 if calls["n"] == 1 else 0  # NXDOMAIN vs NOERROR-NODATA
            return {"rcode": rc, "rcode_name": dnsdoctor.RCODES[rc],
                    "questions": [], "id": 0, "records": [],
                    "ms": 5.0, "server": resolver}
        report = dnsdoctor.audit_propagation("example.com", "A", 1, fetch)
        self.assertFalse(report["consistent"])
        self.assertEqual(report["errors"], [])  # legitimate measured disagreement


class TestCliExitCodes(unittest.TestCase):
    def test_lookup_via_system_resolver_non_address_type_exits_2(self):
        import io
        from contextlib import redirect_stderr
        err = io.StringIO()
        with redirect_stderr(err):
            rc = dnsdoctor.main(["--no-color", "lookup", "example.com", "MX",
                                 "--resolver", "system"])
        self.assertEqual(rc, 2)
        self.assertIn("A/AAAA", err.getvalue())


def network_available():
    import socket
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=2).close()
        return True
    except OSError:
        return False


@unittest.skipUnless(network_available(), "no network")
class TestLiveUdp(unittest.TestCase):
    def test_google_dns_answers(self):
        res = dnsdoctor.query_udp("dns.google", "A", "8.8.8.8", timeout=4)
        self.assertEqual(res["rcode"], 0)
        self.assertTrue(dnsdoctor.find_records(res["records"], "A"))


class AccentColorTest(unittest.TestCase):
    """The highlight color is amber; blue, purple and cyan ANSI codes are never used."""

    def test_accent_is_amber(self):
        self.assertEqual(dnsdoctor.Palette(True).accent("x"), "\x1b[1;33mx\x1b[0m")
        self.assertEqual(dnsdoctor.Palette(False).accent("x"), "x")
        self.assertFalse(hasattr(dnsdoctor.Palette, "cyan"))

    def test_no_blue_family_codes_in_source(self):
        with open(dnsdoctor.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIsNone(re.search(r'_(?:w|wrap)\("(?:34|35|36|94|95|96)"', src))


if __name__ == "__main__":
    unittest.main()
