#!/usr/bin/env python3
"""Routing security check for one network.

Give it an AS number. It reads public data from IRR Explorer (run by NLNOG)
and PeeringDB, and prints a plain-English report:

  - which prefixes the network announces in BGP
  - whether each one is RPKI valid, invalid, or has no ROA
  - whether each one has a route object in the right registry
  - which ROAs to create, and which existing ROAs are risky
  - whether the network publishes an AS-SET, whether it works, and whether
    it lists private or reserved AS numbers

It only reads public data. It never logs into a router or a portal.

    python route_check.py AS64500
    python route_check.py 64500 --json

Watch mode, for running on your own server every day: it compares each check
with the last one and sends an alert (Telegram, a chat webhook or email) when
something in the network's routing records changes.

    python route_check.py AS64500 --watch /var/lib/route-check
    python route_check.py --test-alert

Needs Python 3.8 or newer and nothing else.
"""

import argparse
import json
import os
import re
import smtplib
import socket
import ssl
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from ipaddress import ip_network
from typing import Callable, Dict, List, Optional, Set, Tuple

VERSION = "0.3.0"
IRREXPLORER = "https://irrexplorer.nlnog.net"
PEERINGDB = "https://www.peeringdb.com"
USER_AGENT = "route-check/%s (+https://github.com/blessing-Igboanusi/routing-security-lab)" % VERSION

# The registry where a route object is expected, by the RIR that holds the
# address space. This is the same mapping IRR Explorer uses.
EXPECTED_IRR = {
    "AFRINIC": "AFRINIC",
    "APNIC": "APNIC",
    "ARIN": "ARIN",
    "LACNIC": "LACNIC",
    "RIPE NCC": "RIPE",
    "Registro.BR": "TC",
}

AFRINIC_ROA_STEPS = "MyAFRINIC (my.afrinic.net) > Resources > Resource Certification > Issue ROA's"
AFRINIC_IRR_STEPS = "AFRINIC WHOIS (whois.afrinic.net) > Create Object"
AFRINIC_RPKI_GUIDE = "https://afrinic.net/support/rpki"
AFRINIC_IRR_GUIDE = "https://afrinic.net/irr-guide"

# AS numbers that should never be used on the internet: the private, documentation
# and reserved ranges in the NLNOG BGP Filter Guide (bgpfilterguide.nlnog.net).
BOGON_ASNS = (
    (0, 0),                      # RFC 7607
    (23456, 23456),              # RFC 4893, AS_TRANS
    (64496, 64511),              # RFC 5398, documentation
    (64512, 65534),              # RFC 6996, private
    (65535, 65535),              # RFC 7300
    (65536, 65551),              # RFC 5398, documentation
    (65552, 131071),             # IANA reserved
    (4200000000, 4294967294),    # RFC 6996, private
    (4294967295, 4294967295),    # RFC 7300
)


def is_bogon_asn(asn: int) -> bool:
    return any(low <= asn <= high for low, high in BOGON_ASNS)


# --------------------------------------------------------------------------
# Fetching public data
# --------------------------------------------------------------------------

class FetchError(Exception):
    """A data source could not be reached or gave an unexpected answer."""


BUSY_CODES = (502, 503, 504)


def get_json(url: str, timeout: int = 90, retry_wait: int = 10):
    host = urllib.parse.urlparse(url).netloc
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    try:
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            if error.code not in BUSY_CODES:
                raise
            # The server was busy or too slow. Wait and try once more.
            print("%s is busy (HTTP %s). Trying again in %d seconds..." % (host, error.code, retry_wait),
                  file=sys.stderr)
            time.sleep(retry_wait)
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        if error.code == 429:
            raise FetchError("%s says there were too many requests. Wait a minute and try again." % host)
        if error.code in BUSY_CODES:
            raise FetchError("%s was busy or took too long to answer (HTTP %s). Very large networks "
                             "can take longer than it allows, so try a smaller one, or try again in a "
                             "few minutes." % (host, error.code))
        raise FetchError("%s answered with an error (HTTP %s)." % (host, error.code))
    except urllib.error.URLError as error:
        raise FetchError("Could not reach %s (%s). Check your internet connection." % (host, error.reason))
    except (socket.timeout, TimeoutError):
        raise FetchError("%s took too long to answer. Try again later." % host)
    try:
        return json.loads(body)
    except ValueError:
        raise FetchError("%s gave an answer this tool could not read." % host)


def fetch_irrexplorer(asn: int) -> dict:
    return get_json("%s/api/prefixes/asn/AS%d" % (IRREXPLORER, asn))


def fetch_peeringdb(asn: int) -> dict:
    return get_json("%s/api/net?asn=%d" % (PEERINGDB, asn), timeout=30)


def fetch_set_expansion(name: str) -> list:
    return get_json("%s/api/sets/expand/%s" % (IRREXPLORER, urllib.parse.quote(name, safe="")))


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Roa:
    prefix: object  # IPv4Network or IPv6Network
    asn: int
    max_length: int

    def describe(self) -> str:
        return "%s, AS%d, max length /%d" % (self.prefix, self.asn, self.max_length)


@dataclass
class PrefixResult:
    prefix: str
    registry: str
    rpki: str  # VALID, INVALID or NOT_FOUND
    invalid_reason: str = ""  # too_specific, wrong_origin or as0
    covering_roas: List[str] = field(default_factory=list)
    route_objects_in: List[str] = field(default_factory=list)
    expected_irr: str = ""
    other_origins: List[int] = field(default_factory=list)
    irrexplorer_notes: List[str] = field(default_factory=list)


@dataclass
class Report:
    asn: int
    name: str
    checked_at: str
    prefixes: List[PrefixResult] = field(default_factory=list)
    invalid: List[dict] = field(default_factory=list)
    suggested_roas: List[dict] = field(default_factory=list)
    risky_roas: List[dict] = field(default_factory=list)
    unused_roas: List[dict] = field(default_factory=list)
    missing_route_objects: List[dict] = field(default_factory=list)
    route_objects_elsewhere: List[dict] = field(default_factory=list)
    registered_not_announced: List[str] = field(default_factory=list)
    as_set: dict = field(default_factory=dict)
    peeringdb_url: str = ""

    def counts(self) -> dict:
        return {
            "announced": len(self.prefixes),
            "rpki_valid": sum(1 for p in self.prefixes if p.rpki == "VALID"),
            "rpki_invalid": sum(1 for p in self.prefixes if p.rpki == "INVALID"),
            "rpki_not_found": sum(1 for p in self.prefixes if p.rpki == "NOT_FOUND"),
            "route_object_in_expected_registry": sum(
                1 for p in self.prefixes if p.expected_irr and p.expected_irr in p.route_objects_in
            ),
            "risky_roas": len(self.risky_roas),
        }


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

def parse_asn(text: str) -> int:
    cleaned = text.strip().upper().replace(" ", "")
    if cleaned.startswith("AS"):
        cleaned = cleaned[2:]
    if not cleaned.isdigit():
        raise ValueError("'%s' is not an AS number. Use a number like AS64500 or 64500." % text)
    asn = int(cleaned)
    if not 1 <= asn <= 4294967295:
        raise ValueError("%s is outside the range of AS numbers." % text)
    return asn


def load_rows(irr: dict) -> List[Tuple[object, dict]]:
    """IRR Explorer returns one summary per prefix, split into the prefixes
    this AS is involved with (directOrigin) and others overlapping them."""
    rows = []
    for key in ("directOrigin", "overlaps"):
        for row in (irr or {}).get(key) or []:
            try:
                rows.append((ip_network(row["prefix"], strict=False), row))
            except (KeyError, TypeError, ValueError):
                continue
    return rows


def collect_roas(rows) -> Dict[object, List[Roa]]:
    """All ROAs IRR Explorer returned, indexed by their prefix."""
    index: Dict[object, Set[Roa]] = {}
    for net, row in rows:
        for entry in row.get("rpkiRoutes") or []:
            max_length = entry.get("rpkiMaxLength")
            roa = Roa(
                prefix=net,
                asn=int(entry.get("asn") or 0),
                max_length=int(max_length) if max_length is not None else net.prefixlen,
            )
            index.setdefault(net, set()).add(roa)
    return {net: sorted(roas, key=lambda r: (r.asn, r.max_length)) for net, roas in index.items()}


def supernets(prefix):
    """The prefix itself and every less specific prefix that contains it."""
    yield prefix
    for length in range(prefix.prefixlen - 1, -1, -1):
        yield prefix.supernet(new_prefix=length)


def covering_roas(prefix, roa_index) -> List[Roa]:
    found = []
    for net in supernets(prefix):
        found.extend(roa_index.get(net, []))
    return found


def validate(prefix, origin: int, roas: List[Roa]) -> Tuple[str, str]:
    """RPKI route origin validation (RFC 6811)."""
    if not roas:
        return "NOT_FOUND", ""
    for roa in roas:
        if roa.asn == origin and roa.asn != 0 and prefix.prefixlen <= roa.max_length:
            return "VALID", ""
    if any(roa.asn == origin and roa.asn != 0 for roa in roas):
        return "INVALID", "too_specific"
    if all(roa.asn == 0 for roa in roas):
        return "INVALID", "as0"
    return "INVALID", "wrong_origin"


def roa_location(registry: str) -> str:
    if registry == "AFRINIC":
        return AFRINIC_ROA_STEPS
    if registry and registry != "unknown":
        return "the %s portal" % registry
    return "the portal of the registry that holds this address space"


def parse_as_set_names(text: str) -> List[str]:
    """PeeringDB's AS-SET field may hold several names, sometimes written
    as SOURCE::AS-NAME. Return up to three plain names."""
    names = []
    for token in re.split(r"[\s,;]+", text or ""):
        token = token.strip()
        if not token:
            continue
        if "::" in token:
            token = token.split("::", 1)[1]
        if "@" in token:
            token = token.split("@", 1)[0]
        if token and token.upper() not in names:
            names.append(token.upper())
    return names[:3]


def check_as_set(asn: int, pdb: Optional[dict], expand: Callable[[str], list]) -> dict:
    records = (pdb or {}).get("data") or []
    if not records:
        return {"status": "no_peeringdb", "names": [], "detail": "This network has no PeeringDB record."}
    raw = (records[0].get("irr_as_set") or "").strip()
    if not raw:
        return {"status": "missing", "names": [], "detail": "No AS-SET is published in PeeringDB."}

    names = parse_as_set_names(raw)
    results = []
    for name in names:
        if re.fullmatch(r"AS\d+", name):
            results.append({"name": name, "status": "asn",
                            "detail": "This is an AS number, not an AS-SET. That works if you have no customers."})
            continue
        try:
            expansion = expand(name) or []
        except FetchError as error:
            results.append({"name": name, "status": "unchecked", "detail": "Could not check it: %s" % error})
            continue
        if not expansion:
            results.append({"name": name, "status": "not_found",
                            "detail": "No routing registry has an AS-SET called %s." % name})
            continue
        found_in = sorted({e.get("source", "?") for e in expansion if (e.get("name") or "").upper() == name})
        members = {str(m).upper() for e in expansion for m in (e.get("members") or [])}
        # Private or reserved AS numbers anywhere in the set make the filters that
        # peers and route servers build from it wider than they should be.
        bogons = sorted(int(m[2:]) for m in members
                        if re.fullmatch(r"AS\d+", m) and int(m[2:]) != asn and is_bogon_asn(int(m[2:])))
        special = ["AS%d" % b for b in bogons]
        if ("AS%d" % asn) not in members:
            results.append({"name": name, "status": "own_as_missing", "found_in": found_in,
                            "detail": "Found in %s, but AS%d itself is not a member."
                                      % (", ".join(found_in) or "a registry", asn),
                            "special_asns": special})
        else:
            results.append({"name": name, "status": "ok", "found_in": found_in,
                            "detail": "Found in %s, and AS%d is a member." % (", ".join(found_in) or "a registry", asn),
                            "special_asns": special})

    worst = "ok"
    for status in ("not_found", "own_as_missing", "unchecked", "asn"):
        if any(r["status"] == status for r in results):
            worst = status
            break
    return {"status": worst, "names": names, "raw": raw, "sets": results}


def analyse(asn: int, irr: dict, pdb: Optional[dict], expand: Callable[[str], list]) -> Report:
    records = (pdb or {}).get("data") or []
    name = records[0].get("name", "") if records else ""
    report = Report(
        asn=asn,
        name=name,
        checked_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )
    if records and records[0].get("id"):
        report.peeringdb_url = "%s/net/%s" % (PEERINGDB, records[0]["id"])

    rows = load_rows(irr)
    roa_index = collect_roas(rows)

    announced = []
    for net, row in rows:
        origins = {int(o) for o in row.get("bgpOrigins") or []}
        irr_origins = {
            int(o.get("asn") or 0)
            for objects in (row.get("irrRoutes") or {}).values()
            for o in objects
        }
        if asn in origins:
            announced.append((net, row, origins))
        elif asn in irr_origins:
            # Route objects for prefixes that are not announced. (ROAs are
            # checked separately below.)
            report.registered_not_announced.append(str(net))

    announced.sort(key=lambda item: (item[0].version, item[0]))
    announced_set = {net for net, _, _ in announced}

    for net, row, origins in announced:
        registry = row.get("rir") or "unknown"
        expected = EXPECTED_IRR.get(registry, "")
        roas = covering_roas(net, roa_index)
        status, reason = validate(net, asn, roas)
        sources = sorted(
            source for source, objects in (row.get("irrRoutes") or {}).items()
            if any(int(o.get("asn") or 0) == asn for o in objects)
        )
        notes = [m.get("text", "") for m in row.get("messages") or []
                 if m.get("category") in ("danger", "warning", "info")]
        report.prefixes.append(PrefixResult(
            prefix=str(net), registry=registry, rpki=status, invalid_reason=reason,
            covering_roas=[r.describe() for r in roas], route_objects_in=sources,
            expected_irr=expected, other_origins=sorted(origins - {asn}), irrexplorer_notes=notes,
        ))

        suggestion = {"prefix": str(net), "origin": "AS%d" % asn, "max_length": net.prefixlen,
                      "registry": registry, "where": roa_location(registry)}
        if status == "NOT_FOUND":
            report.suggested_roas.append(suggestion)
        elif status == "INVALID":
            report.invalid.append({"prefix": str(net), "reason": reason,
                                   "covering_roas": [r.describe() for r in roas], "fix": suggestion})

        if not sources:
            report.missing_route_objects.append({"prefix": str(net), "origin": "AS%d" % asn,
                                                 "registry": expected or "the registry that holds this space"})
        elif expected and expected not in sources:
            report.route_objects_elsewhere.append({"prefix": str(net), "found_in": sources, "expected": expected})

    # ROAs for this AS: which announced prefixes does each one cover?
    own_roas = {roa for roas in roa_index.values() for roa in roas if roa.asn == asn}
    covered: Dict[Roa, List] = {roa: [] for roa in own_roas}
    own_index: Dict[object, List[Roa]] = {}
    for roa in own_roas:
        own_index.setdefault(roa.prefix, []).append(roa)
    for net in announced_set:
        for sup in supernets(net):
            for roa in own_index.get(sup, []):
                if net.prefixlen <= roa.max_length:
                    covered[roa].append(net)

    for roa in sorted(own_roas, key=lambda r: (r.prefix.version, r.prefix, r.max_length)):
        inside = sorted(covered[roa])
        if not inside:
            report.unused_roas.append({"roa": roa.describe()})
            continue
        if roa.max_length > roa.prefix.prefixlen:
            allows = 2 ** (roa.max_length - roa.prefix.prefixlen + 1) - 1
            if len(inside) < allows:
                report.risky_roas.append({
                    "roa": roa.describe(),
                    "allows": allows,
                    "announced": len(inside),
                    "replace_with": [{"prefix": str(p), "origin": "AS%d" % asn, "max_length": p.prefixlen}
                                     for p in inside],
                })

    report.as_set = check_as_set(asn, pdb, expand)
    return report


# --------------------------------------------------------------------------
# Plain-English report
# --------------------------------------------------------------------------

def wrap(text: str, indent: int = 2, width: int = 92) -> str:
    # Break lines only at spaces, so names like AS-SET and prefixes stay whole.
    pad = " " * indent
    return textwrap.fill(text, width=width, initial_indent=pad, subsequent_indent=pad,
                         break_on_hyphens=False, break_long_words=False)


def bogon_text(asns: List[str]) -> str:
    shown = ", ".join(asns[:10]) + (" and %d more" % (len(asns) - 10) if len(asns) > 10 else "")
    return ("It lists %s. These numbers are private or reserved and should never be used on the "
            "internet. Peers and exchange route servers build filters from your AS-SET, so extra "
            "numbers make those filters accept more than they should. Remove them from the AS-SET."
            % shown)


def bullet(text: str, width: int = 92) -> str:
    return textwrap.fill(text, width=width, initial_indent="  - ", subsequent_indent="    ",
                         break_on_hyphens=False, break_long_words=False)


def item(number: int, title: str, text: str) -> List[str]:
    head = "  %d. %s" % (number, title)
    return [head, wrap(text, indent=5)]


def render(report: Report) -> str:
    c = report.counts()
    lines = []
    title = "Routing security check: AS%d" % report.asn
    if report.name:
        title += " (%s)" % report.name
    lines += [title, "=" * len(title),
              "Checked %s, using IRR Explorer (NLNOG) and PeeringDB." % report.checked_at,
              "This tool only reads public data. Check every change before you make it.", ""]

    as_set = report.as_set
    if as_set.get("names"):
        as_set_line = ", ".join(as_set["names"])
    else:
        as_set_line = {"no_peeringdb": "no PeeringDB record", "missing": "none published",
                       "unchecked": "not checked"}.get(as_set.get("status"), "none")

    lines += ["SUMMARY",
              "  Prefixes announced in BGP:           %d" % c["announced"],
              "  RPKI valid / invalid / no ROA:       %d / %d / %d"
              % (c["rpki_valid"], c["rpki_invalid"], c["rpki_not_found"]),
              "  Route object in the right registry:  %d of %d"
              % (c["route_object_in_expected_registry"], c["announced"]),
              "  Risky ROAs (max length too long):    %d" % c["risky_roas"],
              "  AS-SET in PeeringDB:                 %s" % as_set_line, ""]

    if report.prefixes:
        lines += ["PREFIXES ANNOUNCED BY AS%d" % report.asn,
                  "  %-26s %-10s %-22s %s" % ("Prefix", "RPKI", "Route object in", "Address space from")]
        for p in report.prefixes:
            rpki = {"NOT_FOUND": "no ROA"}.get(p.rpki, p.rpki.lower())
            objects = ", ".join(p.route_objects_in) or "none"
            lines.append("  %-26s %-10s %-22s %s" % (p.prefix, rpki, objects, p.registry))
        lines.append("")
    else:
        lines += [wrap("IRR Explorer does not see AS%d announcing any prefixes in BGP. If that is "
                       "wrong, check the AS number." % report.asn), ""]

    lines.append("WHAT TO FIX, MOST IMPORTANT FIRST")
    n = 0

    for bad in report.invalid:
        n += 1
        fix = bad["fix"]
        covering = "; ".join(bad["covering_roas"])
        if bad["reason"] == "too_specific":
            text = ("A ROA exists for your AS, but its max length is shorter than this prefix "
                    "(%s). Networks that validate RPKI drop this route. Fix: add a ROA for %s, "
                    "origin %s, max length /%d, in %s. Don't just raise the max length on the "
                    "existing ROA: that would allow more prefixes than you announce."
                    % (covering, fix["prefix"], fix["origin"], fix["max_length"], fix["where"]))
        elif bad["reason"] == "as0":
            text = ("This space is covered by an AS0 ROA (%s), which means its holder says it "
                    "should not be routed. Networks that validate RPKI drop this route. Talk to "
                    "the holder of the address space." % covering)
        else:
            text = ("The ROA covering this space names a different AS (%s). Networks that validate "
                    "RPKI drop this route. If AS%d should announce it, the holder of the address "
                    "space must add a ROA for %s, origin %s, max length /%d. If AS%d should not "
                    "announce it, stop announcing it."
                    % (covering, report.asn, fix["prefix"], fix["origin"], fix["max_length"], report.asn))
        lines += item(n, "URGENT: %s is RPKI invalid" % bad["prefix"], text)
        lines.append("")

    if report.suggested_roas:
        n += 1
        lines += item(n, "Create ROAs for prefixes that have none",
                      "Use one ROA per prefix you announce, with max length equal to its own "
                      "length. Without a ROA, a prefix is also exposed at internet exchanges: many "
                      "route servers then only check that it appears in a list built from AS-SETs, "
                      "not which network is announcing it, so someone else's announcement of it can "
                      "get through. Only the organisation that holds the address space can create "
                      "its ROAs; if your upstream gave you this space, ask them.")
        lines.append("     %-26s %-12s %-11s %s" % ("Prefix", "Origin", "Max length", "Address space from"))
        for s in report.suggested_roas:
            lines.append("     %-26s %-12s %-11s %s" % (s["prefix"], s["origin"], "/%d" % s["max_length"], s["registry"]))
        lines.append(wrap("For AFRINIC space, create them in %s. For other space, use that "
                          "registry's portal." % AFRINIC_ROA_STEPS, indent=5))
        lines.append("")

    for risky in report.risky_roas:
        n += 1
        replace = ", ".join("%s (max /%d)" % (r["prefix"], r["max_length"]) for r in risky["replace_with"])
        lines += item(n, "Risky ROA: %s" % risky["roa"],
                      "This ROA allows %s different prefixes, but you announce %d of them. Someone "
                      "could announce one of the others with your AS number as the origin, and it "
                      "would look valid. Replace it with ROAs for exactly what you announce: %s. "
                      "Create the new ROAs first, check they show as valid, then remove the old one. "
                      "Keep the wide ROA only if you need to announce more specific routes at short "
                      "notice, for example for DDoS protection."
                      % ("{:,}".format(risky["allows"]), risky["announced"], replace))
        lines.append("")

    if report.missing_route_objects:
        n += 1
        lines += item(n, "Create route objects",
                      "Peers build filters from route objects, so a prefix without one can be "
                      "filtered out. For AFRINIC space, use %s and choose route (IPv4) or route6 "
                      "(IPv6). For other space, use that registry's database. Create one for each "
                      "of these:" % AFRINIC_IRR_STEPS)
        for m in report.missing_route_objects:
            lines.append("     %-26s origin %-12s in %s" % (m["prefix"], m["origin"], m["registry"]))
        lines.append("")

    for elsewhere in report.route_objects_elsewhere:
        n += 1
        lines += item(n, "Route object in the wrong registry: %s" % elsewhere["prefix"],
                      "Found only in %s. The registry that holds this space is %s, so create the "
                      "route object there too." % (", ".join(elsewhere["found_in"]), elsewhere["expected"]))
        lines.append("")

    status = as_set.get("status")
    if status in ("missing", "no_peeringdb"):
        n += 1
        lines += item(n, "Publish an AS-SET",
                      "%s Peers use your AS-SET to build the filters they apply to your routes. "
                      "Create it in %s (choose as-set, and list AS%d and any customer AS numbers "
                      "as members), then add its name to your PeeringDB record."
                      % (as_set.get("detail", ""), AFRINIC_IRR_STEPS, report.asn))
        lines.append("")
    else:
        for s in as_set.get("sets", []):
            if s["status"] in ("not_found", "own_as_missing", "unchecked"):
                n += 1
                lines += item(n, "AS-SET %s" % s["name"], s["detail"] + {
                    "not_found": " Peers can't build filters from it. Create it, or correct the name in PeeringDB.",
                    "own_as_missing": " Peers filtering from this AS-SET may drop your own prefixes. Add AS%d to its members."
                                      % report.asn,
                    "unchecked": "",
                }[s["status"]])
                lines.append("")
            if s.get("special_asns"):
                n += 1
                lines += item(n, "AS-SET %s includes private or reserved AS numbers" % s["name"],
                              bogon_text(s["special_asns"]))
                lines.append("")

    if n == 0 and report.prefixes:
        text = ("Nothing to fix. Every announced prefix is RPKI valid and has a route object in "
                "the right registry")
        text += ", and the AS-SET works." if status == "ok" else (
            ". The AS-SET could not be checked." if status == "unchecked" else ".")
        lines += [wrap(text), ""]

    extra = []
    for unused in report.unused_roas:
        extra.append("ROA %s covers nothing you announce. Keep it if you announce it on purpose "
                     "sometimes (for example as a backup); otherwise consider removing it." % unused["roa"])
    if report.registered_not_announced:
        extra.append("Registered for AS%d but not seen in BGP: %s."
                     % (report.asn, ", ".join(report.registered_not_announced)))
    for p in report.prefixes:
        if p.other_origins:
            extra.append("%s is also announced by %s. If you didn't arrange that, investigate."
                         % (p.prefix, ", ".join("AS%d" % o for o in p.other_origins)))
    for s in as_set.get("sets", []):
        if s["status"] in ("ok", "asn"):
            extra.append("AS-SET %s: %s" % (s["name"], s["detail"]))
    if extra:
        lines.append("ALSO WORTH KNOWING")
        for text in extra:
            lines.append(bullet(text))
        lines.append("")

    notes = [(p.prefix, note) for p in report.prefixes for note in p.irrexplorer_notes]
    if notes:
        lines.append("IRR EXPLORER'S OWN NOTES")
        for prefix, note in notes:
            lines.append(bullet("%s: %s" % (prefix, note)))
        lines.append("")

    lines += ["LINKS",
              "  This network in IRR Explorer:  %s/asn/AS%d" % (IRREXPLORER, report.asn)]
    if report.peeringdb_url:
        lines.append("  This network in PeeringDB:     %s" % report.peeringdb_url)
    lines += ["  AFRINIC RPKI guide:            %s" % AFRINIC_RPKI_GUIDE,
              "  AFRINIC IRR guide:             %s" % AFRINIC_IRR_GUIDE]
    return "\n".join(lines) + "\n"


def to_json(report: Report) -> str:
    data = asdict(report)
    data["counts"] = report.counts()
    data["tool"] = "route-check %s" % VERSION
    return json.dumps(data, indent=2)


def run_check(asn: int) -> Report:
    """Fetch the public data and analyse it. Raises FetchError if IRR Explorer
    can't be reached; if only PeeringDB is down, the AS-SET check is skipped."""
    irr = fetch_irrexplorer(asn)
    try:
        pdb = fetch_peeringdb(asn)
    except FetchError as error:
        print("Note: could not check PeeringDB (%s). The AS-SET check is skipped." % error, file=sys.stderr)
        pdb = None
    report = analyse(asn, irr, pdb, fetch_set_expansion)
    if pdb is None:
        report.as_set = {"status": "unchecked", "names": [], "detail": "PeeringDB could not be reached."}
    return report


# --------------------------------------------------------------------------
# Watch mode: compare with the last saved check and alert on changes
# --------------------------------------------------------------------------

WEB_CHECK = "https://blessing-igboanusi.github.io/routing-security-lab/check/"
TELEGRAM_API = "https://api.telegram.org"
MIN_INTERVAL = 3600  # seconds; watch mode checks a network at most once an hour


class AlertError(Exception):
    """An alert could not be delivered."""


def prefix_key(text: str):
    net = ip_network(text, strict=False)
    return (net.version, net)


def join_and(items: List[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def has_expected_object(p: dict) -> bool:
    if p.get("expected_irr"):
        return p["expected_irr"] in (p.get("route_objects_in") or [])
    return bool(p.get("route_objects_in"))


def compare(old: dict, new: dict) -> List[Tuple[str, str]]:
    """What changed between two saved checks of the same network, as
    (kind, text) pairs. kind is "worse", "better" or "info"."""
    changes = []
    asn = new.get("asn")
    old_p = {p["prefix"]: p for p in old.get("prefixes") or []}
    new_p = {p["prefix"]: p for p in new.get("prefixes") or []}

    for prefix in sorted(set(new_p) - set(old_p), key=prefix_key):
        p = new_p[prefix]
        problems = []
        if p.get("rpki") == "INVALID":
            problems.append("it is RPKI invalid")
        elif p.get("rpki") == "NOT_FOUND":
            problems.append("it has no ROA")
        if not p.get("route_objects_in"):
            problems.append("it has no route object")
        elif not has_expected_object(p):
            problems.append("its route object is not in %s" % p["expected_irr"])
        if problems:
            changes.append(("worse", "New prefix %s is announced, but %s." % (prefix, join_and(problems))))
        else:
            changes.append(("info", "New prefix %s is announced. It is RPKI valid and has a route object "
                                    "in the right registry." % prefix))

    for prefix in sorted(set(old_p) - set(new_p), key=prefix_key):
        changes.append(("info", "%s is no longer announced." % prefix))

    for prefix in sorted(set(old_p) & set(new_p), key=prefix_key):
        a, b = old_p[prefix], new_p[prefix]
        before, after = a.get("rpki"), b.get("rpki")
        if before != after:
            if after == "INVALID":
                changes.append(("worse", "URGENT: %s is now RPKI invalid. Networks that validate RPKI "
                                         "will drop it." % prefix))
            elif before == "INVALID" and after == "VALID":
                changes.append(("better", "%s is RPKI valid again." % prefix))
            elif before == "INVALID":
                changes.append(("better", "%s is no longer RPKI invalid, but it has no ROA." % prefix))
            elif after == "NOT_FOUND":
                changes.append(("worse", "%s has lost its ROA. It was RPKI valid." % prefix))
            elif after == "VALID":
                changes.append(("better", "%s now has a valid ROA." % prefix))
        where = b.get("expected_irr") or a.get("expected_irr") or "a routing registry"
        if has_expected_object(a) and not has_expected_object(b):
            changes.append(("worse", "%s no longer has a route object in %s." % (prefix, where)))
        elif has_expected_object(b) and not has_expected_object(a):
            changes.append(("better", "%s now has a route object in %s." % (prefix, where)))
        added = sorted(set(b.get("other_origins") or []) - set(a.get("other_origins") or []))
        gone = sorted(set(a.get("other_origins") or []) - set(b.get("other_origins") or []))
        if added:
            changes.append(("worse", "%s is now also announced by %s. If you didn't arrange that, "
                                     "investigate: it could be a hijack or a leak."
                            % (prefix, join_and(["AS%d" % o for o in added]))))
        if gone:
            changes.append(("info", "%s is no longer announced by %s."
                            % (prefix, join_and(["AS%d" % o for o in gone]))))

    old_risky = {r["roa"]: r for r in old.get("risky_roas") or []}
    new_risky = {r["roa"]: r for r in new.get("risky_roas") or []}
    for roa in sorted(set(new_risky) - set(old_risky)):
        r = new_risky[roa]
        changes.append(("worse", "New risky ROA: %s allows %s prefixes, and you announce %d of them."
                        % (roa, "{:,}".format(r["allows"]), r["announced"])))
    for roa in sorted(set(old_risky) - set(new_risky)):
        changes.append(("better", "ROA %s is no longer risky." % roa))

    old_unused = {r["roa"] for r in old.get("unused_roas") or []}
    for r in new.get("unused_roas") or []:
        if r["roa"] not in old_unused:
            changes.append(("info", "ROA %s now covers nothing you announce." % r["roa"]))

    changes += compare_as_set(asn, old.get("as_set") or {}, new.get("as_set") or {})
    return changes


def compare_as_set(asn, old: dict, new: dict) -> List[Tuple[str, str]]:
    if "unchecked" in (old.get("status"), new.get("status")):
        return []  # PeeringDB was down for one of the checks, so there is nothing fair to compare
    changes = []
    unpublished = ("missing", "no_peeringdb")
    if new.get("status") in unpublished and old.get("status") not in unpublished:
        changes.append(("worse", "Your AS-SET is no longer published in PeeringDB."))
        return changes
    if old.get("status") in unpublished and new.get("status") not in unpublished:
        changes.append(("better", "PeeringDB now lists your AS-SET: %s." % join_and(new.get("names") or [])))
    elif (old.get("names") or []) != (new.get("names") or []):
        changes.append(("info", "PeeringDB now lists %s as your AS-SET (it was %s)."
                        % (join_and(new.get("names") or []), join_and(old.get("names") or []))))

    old_sets = {s["name"]: s for s in old.get("sets") or []}
    for s in new.get("sets") or []:
        before = old_sets.get(s["name"])
        if before is None or s.get("status") == "unchecked" or before.get("status") == "unchecked":
            continue
        if s["status"] != before["status"]:
            if s["status"] == "not_found":
                changes.append(("worse", "AS-SET %s can no longer be found in any routing registry." % s["name"]))
            elif s["status"] == "own_as_missing":
                changes.append(("worse", "AS%s is no longer a member of AS-SET %s." % (asn, s["name"])))
            elif s["status"] == "ok":
                changes.append(("better", "AS-SET %s now works: it exists and AS%s is a member." % (s["name"], asn)))
        added = sorted(set(s.get("special_asns") or []) - set(before.get("special_asns") or []))
        gone = sorted(set(before.get("special_asns") or []) - set(s.get("special_asns") or []))
        if added:
            changes.append(("worse", "AS-SET %s now lists private or reserved AS numbers: %s."
                            % (s["name"], join_and(added))))
        if gone:
            changes.append(("better", "AS-SET %s no longer lists %s." % (s["name"], join_and(gone))))
    return changes


def alert_text(old: dict, new: dict, changes: List[Tuple[str, str]]) -> Tuple[str, str]:
    """The alert's subject line and body."""
    name = " (%s)" % new["name"] if new.get("name") else ""
    subject = "Route Check: %d change%s for AS%d%s" % (len(changes), "" if len(changes) == 1 else "s",
                                                       new["asn"], name)
    lines = [subject,
             "Checked %s, compared with the check on %s." % (new.get("checked_at"), old.get("checked_at")), ""]
    for kind, heading in (("worse", "NEEDS ATTENTION"), ("better", "FIXED OR IMPROVED"),
                          ("info", "FOR INFORMATION")):
        found = [text for k, text in changes if k == kind]
        if found:
            lines.append(heading)
            lines += [bullet(text) for text in found]
            lines.append("")
    lines.append("Full report: %s?asn=%d" % (WEB_CHECK, new["asn"]))
    return subject, "\n".join(lines) + "\n"


def alert_channels() -> List[str]:
    env = os.environ
    channels = []
    if env.get("ROUTE_CHECK_TELEGRAM_TOKEN") and env.get("ROUTE_CHECK_TELEGRAM_CHAT"):
        channels.append("Telegram")
    if env.get("ROUTE_CHECK_WEBHOOK_URL"):
        channels.append("webhook")
    if env.get("ROUTE_CHECK_SMTP_HOST") and env.get("ROUTE_CHECK_MAIL_TO"):
        channels.append("email")
    return channels


def post_json(url: str, payload: dict, what: str) -> None:
    # Error messages name the service only, never the address, which can hold a secret.
    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read()
    except urllib.error.HTTPError as error:
        raise AlertError("%s refused the alert (HTTP %s). Check its settings." % (what, error.code))
    except urllib.error.URLError as error:
        raise AlertError("Could not reach %s (%s)." % (what, error.reason))
    except (socket.timeout, TimeoutError):
        raise AlertError("%s took too long to answer." % what)


def send_telegram(subject: str, text: str) -> None:
    if len(text) > 4000:  # Telegram's limit is 4,096 characters per message
        text = text[:3980] + "\n[shortened]"
    post_json("%s/bot%s/sendMessage" % (TELEGRAM_API, os.environ["ROUTE_CHECK_TELEGRAM_TOKEN"]),
              {"chat_id": os.environ["ROUTE_CHECK_TELEGRAM_CHAT"], "text": text,
               "disable_web_page_preview": True}, "Telegram")


def send_webhook(subject: str, text: str) -> None:
    # {"text": ...} is the format Slack, Mattermost, Rocket.Chat and Google Chat accept.
    post_json(os.environ["ROUTE_CHECK_WEBHOOK_URL"], {"text": text}, "The webhook")


def send_email(subject: str, text: str) -> None:
    env = os.environ
    host = env["ROUTE_CHECK_SMTP_HOST"]
    port = int(env.get("ROUTE_CHECK_SMTP_PORT") or 587)
    user = env.get("ROUTE_CHECK_SMTP_USER", "")
    to = [address.strip() for address in env["ROUTE_CHECK_MAIL_TO"].split(",") if address.strip()]
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = env.get("ROUTE_CHECK_MAIL_FROM") or user or to[0]
    message["To"] = ", ".join(to)
    message.set_content(text)
    context = ssl.create_default_context()
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=30, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=30)
        with server:
            if port != 465:
                server.ehlo()
                if server.has_extn("starttls"):
                    server.starttls(context=context)
                    server.ehlo()
                elif user:
                    raise AlertError("%s doesn't offer an encrypted connection, so your password was "
                                     "not sent." % host)
            if user:
                server.login(user, env.get("ROUTE_CHECK_SMTP_PASSWORD", ""))
            server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise AlertError("%s did not accept the email username or password." % host)
    except (smtplib.SMTPException, OSError) as error:
        raise AlertError("Could not send the email through %s (%s)." % (host, error.__class__.__name__))


def send_alert(subject: str, text: str) -> List[str]:
    """Send through every channel that is set up. Returns what went wrong, if anything."""
    senders = {"Telegram": send_telegram, "webhook": send_webhook, "email": send_email}
    problems = []
    for channel in alert_channels():
        try:
            senders[channel](subject, text)
        except AlertError as error:
            problems.append(str(error))
    return problems


def save_json(path: str, data: dict) -> None:
    # Write to a temporary file first, so an interrupted run never leaves a broken file.
    folder = os.path.dirname(path) or "."
    handle, temp = tempfile.mkstemp(dir=folder, suffix=".tmp")
    with os.fdopen(handle, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temp, path)


def watch(asn: int, folder: str, force: bool = False) -> int:
    history = os.path.join(folder, "history")
    os.makedirs(history, exist_ok=True)
    latest = os.path.join(folder, "AS%d.json" % asn)

    old = None
    if os.path.exists(latest):
        try:
            with open(latest, encoding="utf-8") as f:
                old = json.load(f)
        except (OSError, ValueError):
            print("The last saved check (%s) could not be read, so this check starts again from "
                  "scratch." % latest, file=sys.stderr)
    if old and not force and time.time() - float(old.get("saved_epoch") or 0) < MIN_INTERVAL:
        print("AS%d was checked less than an hour ago, so this run is skipped to go easy on the free "
              "data sources. Add --force to check anyway." % asn)
        return 0

    report = run_check(asn)
    new = json.loads(to_json(report))
    new["saved_epoch"] = int(time.time())
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    snapshot = os.path.join(history, "AS%d-%s.json" % (asn, stamp))
    count = 2
    while os.path.exists(snapshot):  # two checks in the same second: keep both
        snapshot = os.path.join(history, "AS%d-%s-%d.json" % (asn, stamp, count))
        count += 1
    c = report.counts()
    summary = ("%d prefixes announced; RPKI valid / invalid / no ROA: %d / %d / %d; risky ROAs: %d."
               % (c["announced"], c["rpki_valid"], c["rpki_invalid"], c["rpki_not_found"], c["risky_roas"]))

    if old is None:
        save_json(latest, new)
        save_json(snapshot, new)
        print("First check of AS%d saved in %s. %s" % (asn, folder, summary))
        print("From now on, each run compares with the last check and reports what changed.")
        if not alert_channels():
            print("No alerts are set up yet, so changes will only be printed here. Run with "
                  "--test-alert after setting them up.")
        return 0

    changes = compare(old, new)
    if not changes:
        save_json(latest, new)
        print("No changes for AS%d since %s. %s" % (asn, old.get("checked_at"), summary))
        return 0

    subject, text = alert_text(old, new, changes)
    print(text)
    problems = send_alert(subject, text)
    if problems:
        for problem in problems:
            print("Alert not sent: %s" % problem, file=sys.stderr)
        print("The last saved check was kept, so the next run will report these changes again.",
              file=sys.stderr)
        return 1
    save_json(latest, new)
    save_json(snapshot, new)
    return 0


def send_test_alert() -> int:
    channels = alert_channels()
    if not channels:
        print("No alerts are set up. Set ROUTE_CHECK_TELEGRAM_TOKEN and ROUTE_CHECK_TELEGRAM_CHAT, or "
              "ROUTE_CHECK_WEBHOOK_URL, or ROUTE_CHECK_SMTP_HOST and ROUTE_CHECK_MAIL_TO, then try again.",
              file=sys.stderr)
        return 1
    problems = send_alert("Route Check: test alert",
                          "This is a test alert from Route Check. If you can read it, alerts work.\n")
    for problem in problems:
        print("Alert not sent: %s" % problem, file=sys.stderr)
    if problems:
        return 1
    print("Test alert sent by %s." % join_and(channels))
    return 0


# --------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Plain-English routing security check for one network, from public data.")
    parser.add_argument("asn", nargs="?", help="AS number, for example AS64500 or 64500")
    parser.add_argument("--json", action="store_true", help="print the results as JSON instead")
    parser.add_argument("--watch", metavar="FOLDER",
                        help="compare with the last check saved in FOLDER, save this one, and alert on changes")
    parser.add_argument("--force", action="store_true",
                        help="with --watch, check even if the last check was less than an hour ago")
    parser.add_argument("--test-alert", action="store_true",
                        help="send a test message through the alerts that are set up, then stop")
    parser.add_argument("--version", action="version", version="route-check %s" % VERSION)
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    if args.test_alert:
        return send_test_alert()
    if not args.asn:
        print("Give an AS number, for example: python route_check.py AS64500", file=sys.stderr)
        return 2
    try:
        asn = parse_asn(args.asn)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    if args.watch and args.json:
        print("--json and --watch can't be used together.", file=sys.stderr)
        return 2

    try:
        if args.watch:
            return watch(asn, args.watch, args.force)
        report = run_check(asn)
    except FetchError as error:
        print("Could not get routing data: %s" % error, file=sys.stderr)
        return 1
    print(to_json(report) if args.json else render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
