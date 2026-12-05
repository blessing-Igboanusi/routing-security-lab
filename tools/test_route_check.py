"""Tests for route_check.py. Run with:  python -m unittest test_route_check.py

The test data uses documentation and benchmarking address space and
documentation AS numbers, shaped exactly like IRR Explorer's API answers.
"""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from ipaddress import ip_network
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import route_check as rc  # noqa: E402

ASN = 64500
UPSTREAM = 64501


def row(prefix, bgp=(), roas=(), irr=None, rir="AFRINIC", messages=()):
    """One PrefixSummary, as IRR Explorer's API returns it."""
    return {
        "prefix": prefix,
        "rir": rir,
        "bgpOrigins": list(bgp),
        "rpkiRoutes": [{"asn": a, "rpslText": "", "rpslPk": "", "rpkiStatus": "VALID", "rpkiMaxLength": ml}
                       for a, ml in roas],
        "irrRoutes": {source: [{"asn": a, "rpslText": "", "rpslPk": "", "rpkiStatus": "NOT_FOUND",
                                "rpkiMaxLength": None} for a in asns]
                      for source, asns in (irr or {}).items()},
        "messages": [{"category": c, "text": t} for c, t in messages],
        "categoryOverall": "success",
        "goodnessOverall": 3,
    }


def sample_irr():
    return {
        "directOrigin": [
            row("198.51.100.0/24", bgp=[ASN], roas=[(ASN, 24)], irr={"AFRINIC": [ASN]},
                messages=[("success", "Everything looks good")]),
            row("203.0.113.0/24", bgp=[ASN], irr={"RADB": [ASN]},
                messages=[("warning", "Expected route object in AFRINIC, but only found in other IRRs"),
                          ("info", "No (covering) RPKI ROA found for route objects")]),
            row("192.0.2.0/24", bgp=[ASN], roas=[(UPSTREAM, 24)],
                messages=[("danger", "No route objects match DFZ origin"),
                          ("danger", "RPKI origin does not match BGP origin")]),
            row("2001:db8::/32", bgp=[ASN], roas=[(ASN, 48)], irr={"AFRINIC": [ASN]}),
        ],
        "overlaps": [],
    }


def sample_pdb(as_set="AFRINIC::AS-EXAMPLE"):
    return {"data": [{"id": 99999, "name": "Example Networks", "irr_as_set": as_set}], "meta": {}}


def expansion(name, members, source="AFRINIC"):
    return [{"name": name, "source": source, "depth": 1, "path": [name], "members": members}]


class ParseAsn(unittest.TestCase):
    def test_accepts_common_forms(self):
        for text in ("AS64500", "as64500", "AS 64500", "64500", " 64500 "):
            self.assertEqual(rc.parse_asn(text), 64500)

    def test_rejects_bad_input(self):
        for text in ("AS-FOO", "ASX", "0", "4294967296", ""):
            with self.assertRaises(ValueError):
                rc.parse_asn(text)


class Validation(unittest.TestCase):
    def roa(self, prefix, asn, ml):
        return rc.Roa(ip_network(prefix), asn, ml)

    def test_rfc6811_cases(self):
        p = ip_network("198.18.1.0/24")
        self.assertEqual(rc.validate(p, ASN, []), ("NOT_FOUND", ""))
        self.assertEqual(rc.validate(p, ASN, [self.roa("198.18.0.0/22", ASN, 24)]), ("VALID", ""))
        self.assertEqual(rc.validate(p, ASN, [self.roa("198.18.0.0/22", ASN, 22)]), ("INVALID", "too_specific"))
        self.assertEqual(rc.validate(p, ASN, [self.roa("198.18.0.0/22", UPSTREAM, 24)]), ("INVALID", "wrong_origin"))
        self.assertEqual(rc.validate(p, ASN, [self.roa("198.18.0.0/22", 0, 24)]), ("INVALID", "as0"))
        self.assertEqual(rc.validate(p, ASN, [self.roa("198.18.0.0/22", 0, 24), self.roa("198.18.0.0/22", ASN, 24)]),
                         ("VALID", ""))

    def test_covering_roas_include_less_specifics(self):
        rows = rc.load_rows({"directOrigin": [row("198.18.0.0/22", roas=[(ASN, 24)])], "overlaps": []})
        index = rc.collect_roas(rows)
        found = rc.covering_roas(ip_network("198.18.3.0/24"), index)
        self.assertEqual([r.describe() for r in found], ["198.18.0.0/22, AS64500, max length /24"])

    def test_missing_max_length_means_exact(self):
        rows = rc.load_rows({"directOrigin": [row("198.18.0.0/22", roas=[(ASN, None)])], "overlaps": []})
        (roa,) = rc.collect_roas(rows)[ip_network("198.18.0.0/22")]
        self.assertEqual(roa.max_length, 22)


class FullReport(unittest.TestCase):
    def setUp(self):
        self.report = rc.analyse(ASN, sample_irr(), sample_pdb(),
                                 lambda name: expansion(name, ["AS%d" % UPSTREAM]))

    def test_counts(self):
        self.assertEqual(self.report.counts(), {
            "announced": 4, "rpki_valid": 2, "rpki_invalid": 1, "rpki_not_found": 1,
            "route_object_in_expected_registry": 2, "risky_roas": 1,
        })

    def test_findings(self):
        r = self.report
        self.assertEqual([s["prefix"] for s in r.suggested_roas], ["203.0.113.0/24"])
        self.assertEqual(r.suggested_roas[0]["max_length"], 24)
        self.assertIn("MyAFRINIC", r.suggested_roas[0]["where"])
        self.assertEqual([(i["prefix"], i["reason"]) for i in r.invalid], [("192.0.2.0/24", "wrong_origin")])
        self.assertEqual([m["prefix"] for m in r.missing_route_objects], ["192.0.2.0/24"])
        self.assertEqual(r.route_objects_elsewhere, [{"prefix": "203.0.113.0/24", "found_in": ["RADB"],
                                                      "expected": "AFRINIC"}])
        self.assertEqual(r.risky_roas[0]["allows"], 131071)
        self.assertEqual(r.risky_roas[0]["announced"], 1)
        self.assertEqual(r.as_set["status"], "own_as_missing")
        self.assertEqual(r.as_set["names"], ["AS-EXAMPLE"])
        # AS64501 is a documentation AS number, so it should never be in a real AS-SET
        self.assertEqual(r.as_set["sets"][0]["special_asns"], ["AS64501"])

    def test_text_report(self):
        text = rc.render(self.report)
        for expected in ("URGENT: 192.0.2.0/24 is RPKI invalid", "Create ROAs for prefixes that have none",
                         "Risky ROA: 2001:db8::/32", "131,071", "Create route objects",
                         "Route object in the wrong registry: 203.0.113.0/24", "AS-SET AS-EXAMPLE",
                         "AS-SET AS-EXAMPLE includes private or reserved AS numbers",
                         "https://irrexplorer.nlnog.net/asn/AS64500", "https://www.peeringdb.com/net/99999"):
            self.assertIn(expected, text)
        text.encode("ascii")  # plain ASCII, so it prints in any Windows console

    def test_json_report(self):
        data = json.loads(rc.to_json(self.report))
        self.assertEqual(data["counts"]["rpki_invalid"], 1)
        self.assertEqual(data["asn"], ASN)


class RoaRisk(unittest.TestCase):
    def analyse(self, rows):
        return rc.analyse(ASN, {"directOrigin": rows, "overlaps": []}, sample_pdb("AS-EXAMPLE"),
                          lambda name: expansion(name, ["AS%d" % ASN]))

    def test_not_risky_when_everything_allowed_is_announced(self):
        r = self.analyse([
            row("198.18.0.0/23", bgp=[ASN], roas=[(ASN, 24)], irr={"AFRINIC": [ASN]}),
            row("198.18.0.0/24", bgp=[ASN], irr={"AFRINIC": [ASN]}),
            row("198.18.1.0/24", bgp=[ASN], irr={"AFRINIC": [ASN]}),
        ])
        self.assertEqual(r.counts()["rpki_valid"], 3)
        self.assertEqual(r.risky_roas, [])
        self.assertIn("Nothing to fix", rc.render(r))

    def test_ipv4_risky(self):
        r = self.analyse([row("198.18.4.0/22", bgp=[ASN], roas=[(ASN, 24)], irr={"AFRINIC": [ASN]})])
        self.assertEqual((r.risky_roas[0]["allows"], r.risky_roas[0]["announced"]), (7, 1))
        self.assertEqual(r.risky_roas[0]["replace_with"],
                         [{"prefix": "198.18.4.0/22", "origin": "AS64500", "max_length": 22}])

    def test_too_specific_gets_its_own_roa(self):
        r = self.analyse([
            row("198.18.8.0/22", roas=[(ASN, 22)]),
            row("198.18.9.0/24", bgp=[ASN], irr={"AFRINIC": [ASN]}),
        ])
        self.assertEqual(r.invalid[0]["reason"], "too_specific")
        self.assertEqual(r.invalid[0]["fix"]["prefix"], "198.18.9.0/24")
        self.assertEqual(r.invalid[0]["fix"]["max_length"], 24)
        self.assertIn("Don't just raise the max length", " ".join(rc.render(r).split()))

    def test_unused_roa_and_unannounced_route_object(self):
        r = self.analyse([
            row("198.18.12.0/24", roas=[(ASN, 24)]),
            row("198.18.13.0/24", irr={"AFRINIC": [ASN]}),
        ])
        self.assertEqual([u["roa"] for u in r.unused_roas], ["198.18.12.0/24, AS64500, max length /24"])
        self.assertEqual(r.registered_not_announced, ["198.18.13.0/24"])

    def test_other_origin_is_mentioned(self):
        r = self.analyse([row("198.18.16.0/24", bgp=[ASN, 64502], roas=[(ASN, 24)], irr={"AFRINIC": [ASN]})])
        self.assertIn("also announced by AS64502", rc.render(r))


class AsSet(unittest.TestCase):
    def check(self, pdb, expand=lambda name: []):
        return rc.check_as_set(ASN, pdb, expand)

    def test_no_record_and_empty_field(self):
        self.assertEqual(self.check({"data": []})["status"], "no_peeringdb")
        self.assertEqual(self.check(sample_pdb(""))["status"], "missing")

    def test_not_found_ok_and_asn(self):
        self.assertEqual(self.check(sample_pdb("AS-NOPE"))["status"], "not_found")
        ok = self.check(sample_pdb("RIPE::AS-EXAMPLE"), lambda n: expansion(n, ["AS64500", "AS-CUSTOMERS"], "RIPE"))
        self.assertEqual(ok["status"], "ok")
        self.assertEqual(ok["sets"][0]["found_in"], ["RIPE"])
        self.assertEqual(self.check(sample_pdb("AS64500"))["status"], "asn")

    def test_fetch_error_is_reported_not_raised(self):
        def broken(name):
            raise rc.FetchError("timed out")
        self.assertEqual(self.check(sample_pdb("AS-EXAMPLE"), broken)["status"], "unchecked")

    def test_bogon_ranges(self):
        for asn in (0, 23456, 64496, 64511, 64512, 65534, 65535, 65536, 65551, 65552, 131071,
                    4200000000, 4294967294, 4294967295):
            self.assertTrue(rc.is_bogon_asn(asn), asn)
        for asn in (1, 3333, 37347, 64495, 131072, 4199999999):
            self.assertFalse(rc.is_bogon_asn(asn), asn)

    def test_private_members_are_flagged(self):
        members = ["AS64500", "AS65001", "AS4200000001", "AS3333", "AS-CUSTOMERS"]
        result = self.check(sample_pdb("AS-EXAMPLE"), lambda n: expansion(n, members))
        self.assertEqual(result["status"], "ok")
        # the network's own number is never flagged; real AS numbers are left alone
        self.assertEqual(result["sets"][0]["special_asns"], ["AS65001", "AS4200000001"])
        report = rc.analyse(ASN, {"directOrigin": [row("198.51.100.0/24", bgp=[ASN], roas=[(ASN, 24)],
                                                       irr={"AFRINIC": [ASN]})], "overlaps": []},
                            sample_pdb("AS-EXAMPLE"), lambda n: expansion(n, members))
        text = " ".join(rc.render(report).split())
        self.assertIn("AS-SET AS-EXAMPLE includes private or reserved AS numbers", text)
        self.assertIn("It lists AS65001, AS4200000001.", text)
        self.assertNotIn("Nothing to fix", text)

    def test_long_lists_are_shortened(self):
        asns = ["AS%d" % n for n in range(64512, 64531)]
        self.assertTrue(rc.bogon_text(asns).startswith(
            "It lists AS64512, AS64513, AS64514, AS64515, AS64516, AS64517, AS64518, AS64519, "
            "AS64520, AS64521 and 9 more."))

    def test_parse_names(self):
        self.assertEqual(rc.parse_as_set_names("RIPE::AS-FOO AS-BAR, as-foo AS-BAZ@RADB AS-QUX"),
                         ["AS-FOO", "AS-BAR", "AS-BAZ"])


class Fetching(unittest.TestCase):
    """get_json retries once when the server is busy, then explains the problem."""

    def http_error(self, code):
        return rc.urllib.error.HTTPError("https://irrexplorer.nlnog.net/x", code, "busy", {}, None)

    def ok_response(self, data):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(data).encode()
        return response

    def test_busy_then_ok(self):
        with mock.patch.object(rc.urllib.request, "urlopen",
                               side_effect=[self.http_error(504), self.ok_response({"ok": 1})]), \
                mock.patch.object(rc.time, "sleep") as sleep, redirect_stderr(io.StringIO()):
            self.assertEqual(rc.get_json("https://irrexplorer.nlnog.net/x"), {"ok": 1})
            sleep.assert_called_once()

    def test_busy_twice_gives_plain_message(self):
        with mock.patch.object(rc.urllib.request, "urlopen",
                               side_effect=[self.http_error(504), self.http_error(504)]), \
                mock.patch.object(rc.time, "sleep"), redirect_stderr(io.StringIO()):
            with self.assertRaises(rc.FetchError) as caught:
                rc.get_json("https://irrexplorer.nlnog.net/x")
        self.assertIn("took too long", str(caught.exception))
        self.assertIn("try a smaller one", str(caught.exception))

    def test_other_errors_are_not_retried(self):
        with mock.patch.object(rc.urllib.request, "urlopen", side_effect=[self.http_error(404)]), \
                mock.patch.object(rc.time, "sleep") as sleep:
            with self.assertRaises(rc.FetchError) as caught:
                rc.get_json("https://irrexplorer.nlnog.net/x")
        sleep.assert_not_called()
        self.assertIn("HTTP 404", str(caught.exception))


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.saved = (rc.fetch_irrexplorer, rc.fetch_peeringdb, rc.fetch_set_expansion)
        rc.fetch_irrexplorer = lambda asn: sample_irr()
        rc.fetch_peeringdb = lambda asn: sample_pdb()
        rc.fetch_set_expansion = lambda name: expansion(name, ["AS%d" % ASN])

    def tearDown(self):
        rc.fetch_irrexplorer, rc.fetch_peeringdb, rc.fetch_set_expansion = self.saved

    def run_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rc.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_text_and_json(self):
        code, out, _ = self.run_main(["AS64500"])
        self.assertEqual(code, 0)
        self.assertIn("Routing security check: AS64500 (Example Networks)", out)
        code, out, _ = self.run_main(["64500", "--json"])
        self.assertEqual(json.loads(out)["counts"]["announced"], 4)

    def test_bad_asn(self):
        code, _, err = self.run_main(["AS-FOO"])
        self.assertEqual(code, 2)
        self.assertIn("not an AS number", err)

    def test_irrexplorer_down(self):
        def down(asn):
            raise rc.FetchError("Could not reach irrexplorer.nlnog.net")
        rc.fetch_irrexplorer = down
        code, _, err = self.run_main(["AS64500"])
        self.assertEqual(code, 1)
        self.assertIn("Could not get routing data", err)

    def test_peeringdb_down_still_reports(self):
        def down(asn):
            raise rc.FetchError("Could not reach www.peeringdb.com")
        rc.fetch_peeringdb = down
        code, out, err = self.run_main(["AS64500"])
        self.assertEqual(code, 0)
        self.assertIn("AS-SET in PeeringDB:                 not checked", out)
        self.assertIn("could not check PeeringDB", err)

    def test_no_prefixes(self):
        rc.fetch_irrexplorer = lambda asn: {"directOrigin": [], "overlaps": []}
        code, out, _ = self.run_main(["AS64500"])
        self.assertEqual(code, 0)
        self.assertIn("does not see AS64500 announcing any prefixes", out)
        self.assertNotIn("Nothing to fix", out)

    def test_watch_and_json_together_are_refused(self):
        code, _, err = self.run_main(["AS64500", "--json", "--watch", "somewhere"])
        self.assertEqual(code, 2)
        self.assertIn("can't be used together", err)

    def test_missing_asn(self):
        code, _, err = self.run_main([])
        self.assertEqual(code, 2)
        self.assertIn("Give an AS number", err)


def snap(irr=None, pdb=None, members=None):
    """A saved check, as watch mode stores it."""
    report = rc.analyse(ASN, irr or sample_irr(), pdb or sample_pdb(),
                        lambda name: expansion(name, members or ["AS%d" % ASN]))
    return json.loads(rc.to_json(report))


class Compare(unittest.TestCase):
    def test_no_changes(self):
        self.assertEqual(rc.compare(snap(), snap()), [])

    def test_lost_roa_and_route_object(self):
        irr = sample_irr()
        irr["directOrigin"][0] = row("198.51.100.0/24", bgp=[ASN])
        changes = rc.compare(snap(), snap(irr))
        self.assertEqual(changes, [
            ("worse", "198.51.100.0/24 has lost its ROA. It was RPKI valid."),
            ("worse", "198.51.100.0/24 no longer has a route object in AFRINIC."),
        ])

    def test_fixes_are_good_news(self):
        irr = sample_irr()
        irr["directOrigin"][1] = row("203.0.113.0/24", bgp=[ASN], roas=[(ASN, 24)], irr={"AFRINIC": [ASN]})
        irr["directOrigin"][2] = row("192.0.2.0/24", bgp=[ASN], roas=[(ASN, 24)], irr={"AFRINIC": [ASN]})
        changes = rc.compare(snap(), snap(irr))
        self.assertIn(("better", "203.0.113.0/24 now has a valid ROA."), changes)
        self.assertIn(("better", "203.0.113.0/24 now has a route object in AFRINIC."), changes)
        self.assertIn(("better", "192.0.2.0/24 is RPKI valid again."), changes)
        self.assertIn(("better", "192.0.2.0/24 now has a route object in AFRINIC."), changes)
        self.assertFalse([c for c in changes if c[0] == "worse"])

    def test_invalid_and_no_longer_invalid(self):
        irr = sample_irr()
        irr["directOrigin"][0] = row("198.51.100.0/24", bgp=[ASN], roas=[(UPSTREAM, 24)], irr={"AFRINIC": [ASN]})
        changes = rc.compare(snap(), snap(irr))
        self.assertEqual(changes, [("worse", "URGENT: 198.51.100.0/24 is now RPKI invalid. Networks that "
                                             "validate RPKI will drop it.")])
        irr = sample_irr()
        irr["directOrigin"][2] = row("192.0.2.0/24", bgp=[ASN])
        self.assertIn(("better", "192.0.2.0/24 is no longer RPKI invalid, but it has no ROA."),
                      rc.compare(snap(), snap(irr)))

    def test_new_and_withdrawn_prefixes_and_a_new_origin(self):
        irr = sample_irr()
        irr["directOrigin"][0]["bgpOrigins"] = [ASN, 64511]
        irr["directOrigin"][3]["bgpOrigins"] = []
        irr["directOrigin"].append(row("198.18.0.0/24", bgp=[ASN]))
        changes = rc.compare(snap(), snap(irr))
        self.assertIn(("worse", "New prefix 198.18.0.0/24 is announced, but it has no ROA and it has no "
                                "route object."), changes)
        self.assertIn(("info", "2001:db8::/32 is no longer announced."), changes)
        self.assertIn(("worse", "198.51.100.0/24 is now also announced by AS64511. If you didn't arrange "
                                "that, investigate: it could be a hijack or a leak."), changes)

    def test_risky_roa_and_as_set_members(self):
        irr = sample_irr()
        irr["directOrigin"][3] = row("2001:db8::/32", bgp=[ASN], roas=[(ASN, 32)], irr={"AFRINIC": [ASN]})
        changes = rc.compare(snap(), snap(irr, members=["AS%d" % ASN, "AS64512"]))
        self.assertIn(("better", "ROA 2001:db8::/32, AS64500, max length /48 is no longer risky."), changes)
        self.assertIn(("worse", "AS-SET AS-EXAMPLE now lists private or reserved AS numbers: AS64512."), changes)

    def test_as_set_unpublished_or_unchecked(self):
        self.assertIn(("worse", "Your AS-SET is no longer published in PeeringDB."),
                      rc.compare(snap(), snap(pdb=sample_pdb(as_set=""))))
        unchecked = snap()
        unchecked["as_set"] = {"status": "unchecked", "names": [], "detail": "PeeringDB could not be reached."}
        self.assertEqual(rc.compare(snap(), unchecked), [])

    def test_alert_text(self):
        irr = sample_irr()
        irr["directOrigin"][0] = row("198.51.100.0/24", bgp=[ASN])
        old, new = snap(), snap(irr)
        subject, text = rc.alert_text(old, new, rc.compare(old, new))
        self.assertEqual(subject, "Route Check: 2 changes for AS64500 (Example Networks)")
        self.assertIn("NEEDS ATTENTION\n  - 198.51.100.0/24 has lost its ROA.", text)
        self.assertNotIn("FIXED OR IMPROVED", text)
        self.assertIn("Full report: %s?asn=64500" % rc.WEB_CHECK, text)


def clean_env():
    """Start a test with no alert settings, whatever the computer running it has."""
    patcher = mock.patch.dict(os.environ)
    patcher.start()
    for key in [k for k in os.environ if k.startswith("ROUTE_CHECK_")]:
        del os.environ[key]
    return patcher


class Watch(unittest.TestCase):
    def setUp(self):
        self.saved = (rc.fetch_irrexplorer, rc.fetch_peeringdb, rc.fetch_set_expansion, rc.send_webhook)
        self.irr = sample_irr()
        rc.fetch_irrexplorer = lambda asn: self.irr
        rc.fetch_peeringdb = lambda asn: sample_pdb()
        rc.fetch_set_expansion = lambda name: expansion(name, ["AS%d" % ASN])
        self.sent = []
        rc.send_webhook = lambda subject, text: self.sent.append((subject, text))
        self.env = clean_env()
        os.environ["ROUTE_CHECK_WEBHOOK_URL"] = "https://hooks.example/test"
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        rc.fetch_irrexplorer, rc.fetch_peeringdb, rc.fetch_set_expansion, rc.send_webhook = self.saved
        self.env.stop()
        shutil.rmtree(self.folder)

    def run_watch(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rc.main(["AS64500", "--watch", self.folder] + list(extra))
        return code, out.getvalue(), err.getvalue()

    def test_baseline_then_skip_then_no_change_then_alert(self):
        code, out, _ = self.run_watch()
        self.assertEqual(code, 0)
        self.assertIn("First check of AS64500 saved", out)
        self.assertTrue(os.path.exists(os.path.join(self.folder, "AS64500.json")))
        self.assertEqual(len(os.listdir(os.path.join(self.folder, "history"))), 1)

        code, out, _ = self.run_watch()
        self.assertIn("less than an hour ago", out)

        code, out, _ = self.run_watch("--force")
        self.assertIn("No changes for AS64500", out)
        self.assertEqual(self.sent, [])

        self.irr["directOrigin"][0] = row("198.51.100.0/24", bgp=[ASN])
        code, out, _ = self.run_watch("--force")
        self.assertEqual(code, 0)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0][0], "Route Check: 2 changes for AS64500 (Example Networks)")
        self.assertIn("has lost its ROA", out)

        code, out, _ = self.run_watch("--force")
        self.assertIn("No changes for AS64500", out)
        self.assertEqual(len(self.sent), 1)
        # The history keeps the first check and the one with the change, even within the same second
        self.assertEqual(len(os.listdir(os.path.join(self.folder, "history"))), 2)

    def test_failed_alert_keeps_the_old_check(self):
        self.run_watch()

        def refused(subject, text):
            raise rc.AlertError("The webhook refused the alert (HTTP 404). Check its settings.")
        rc.send_webhook = refused
        self.irr["directOrigin"][0] = row("198.51.100.0/24", bgp=[ASN])
        code, _, err = self.run_watch("--force")
        self.assertEqual(code, 1)
        self.assertIn("Alert not sent: The webhook refused the alert", err)

        rc.send_webhook = lambda subject, text: self.sent.append((subject, text))
        code, _, _ = self.run_watch("--force")
        self.assertEqual(code, 0)
        self.assertEqual(len(self.sent), 1)

    def test_nothing_saved_when_irrexplorer_is_down(self):
        def down(asn):
            raise rc.FetchError("Could not reach irrexplorer.nlnog.net")
        rc.fetch_irrexplorer = down
        code, _, err = self.run_watch()
        self.assertEqual(code, 1)
        self.assertIn("Could not get routing data", err)
        self.assertFalse(os.path.exists(os.path.join(self.folder, "AS64500.json")))


class FakeResponse:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return b"{}"


class Alerts(unittest.TestCase):
    def setUp(self):
        self.env = clean_env()

    def tearDown(self):
        self.env.stop()

    def run_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = rc.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_nothing_set_up(self):
        code, _, err = self.run_main(["--test-alert"])
        self.assertEqual(code, 1)
        self.assertIn("No alerts are set up", err)

    def test_telegram_and_webhook(self):
        os.environ.update({"ROUTE_CHECK_TELEGRAM_TOKEN": "123:ABC", "ROUTE_CHECK_TELEGRAM_CHAT": "42",
                           "ROUTE_CHECK_WEBHOOK_URL": "https://hooks.example/secret"})
        requests = []

        def fake_urlopen(request, timeout=None):
            requests.append((request.full_url, json.loads(request.data.decode("utf-8"))))
            return FakeResponse()
        with mock.patch.object(rc.urllib.request, "urlopen", fake_urlopen):
            code, out, _ = self.run_main(["--test-alert"])
        self.assertEqual(code, 0)
        self.assertIn("Test alert sent by Telegram and webhook.", out)
        sent = dict(requests)
        self.assertEqual(sent["https://api.telegram.org/bot123:ABC/sendMessage"]["chat_id"], "42")
        self.assertIn("test alert", sent["https://hooks.example/secret"]["text"])

    def test_errors_never_show_the_secret_address(self):
        os.environ["ROUTE_CHECK_WEBHOOK_URL"] = "https://hooks.example/secret-token"

        def refused(request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
        with mock.patch.object(rc.urllib.request, "urlopen", refused):
            code, _, err = self.run_main(["--test-alert"])
        self.assertEqual(code, 1)
        self.assertIn("The webhook refused the alert (HTTP 404)", err)
        self.assertNotIn("secret-token", err)

    def smtp_server(self, starttls=True):
        server = mock.MagicMock()
        server.__enter__.return_value = server
        server.has_extn.return_value = starttls
        return server

    def test_email(self):
        os.environ.update({"ROUTE_CHECK_SMTP_HOST": "smtp.example", "ROUTE_CHECK_SMTP_USER": "alerts@example.net",
                           "ROUTE_CHECK_SMTP_PASSWORD": "pw", "ROUTE_CHECK_MAIL_TO": "noc@example.net, me@example.net"})
        server = self.smtp_server()
        with mock.patch.object(rc.smtplib, "SMTP", return_value=server) as smtp:
            code, _, _ = self.run_main(["--test-alert"])
        self.assertEqual(code, 0)
        smtp.assert_called_once_with("smtp.example", 587, timeout=30)
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("alerts@example.net", "pw")
        message = server.send_message.call_args[0][0]
        self.assertEqual(message["To"], "noc@example.net, me@example.net")
        self.assertEqual(message["Subject"], "Route Check: test alert")

    def test_email_password_never_sent_unencrypted(self):
        os.environ.update({"ROUTE_CHECK_SMTP_HOST": "smtp.example", "ROUTE_CHECK_SMTP_USER": "alerts@example.net",
                           "ROUTE_CHECK_SMTP_PASSWORD": "pw", "ROUTE_CHECK_MAIL_TO": "noc@example.net"})
        server = self.smtp_server(starttls=False)
        with mock.patch.object(rc.smtplib, "SMTP", return_value=server):
            code, _, err = self.run_main(["--test-alert"])
        self.assertEqual(code, 1)
        self.assertIn("your password was not sent", err)
        server.login.assert_not_called()


if __name__ == "__main__":
    unittest.main()
