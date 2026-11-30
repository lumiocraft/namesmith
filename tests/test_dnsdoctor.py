import os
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


if __name__ == "__main__":
    unittest.main()
