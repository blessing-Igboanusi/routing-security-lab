# route_check: a routing security check for one network

Give `route_check.py` an AS number. It reads public data and tells you, in plain English:

- which prefixes the network announces in BGP
- whether each one is RPKI valid, invalid, or has no ROA
- whether each one has a route object in the right registry
- which ROAs to create, and which existing ROAs are risky because their max length is longer than needed
- whether the network publishes an AS-SET in PeeringDB, whether that AS-SET works, and whether it lists private or reserved AS numbers

It only reads public data. It never logs into a router or a portal, and it never changes anything.

## Use it in your browser

You don't need to install anything. Open **[Route Check](https://blessing-igboanusi.github.io/routing-security-lab/check/)**, type an AS number and click **Check network**. It works on phones too, and it gives the same report as the Python version below, which you can copy or download.

To share a check, copy the address after it runs, for example `https://blessing-igboanusi.github.io/routing-security-lab/check/?asn=3333`.

The page is [check/index.html](../check/index.html) in this repository. It runs entirely in your browser and sends the AS number only to IRR Explorer and PeeringDB.

## Why I built it

When AFRINIC members create ROAs in MyAFRINIC, they get less help than members of some other registries. RIPE NCC and APNIC suggest ROAs based on what a network actually announces in BGP. AFRINIC doesn't, and it doesn't warn you when a ROA's max length is riskier than it needs to be ([NRO comparison of RPKI services, December 2025](https://www.nro.net/technical-coordination/nro-rpki-program/joint-rpki-baseline-documents/overview-of-rpki-services-and-features-offered-by-each-rir/)). This tool gives those suggestions and warnings from public data.

## Where the checks come from

- **RPKI valid, invalid or no ROA:** the standard rule routers use ([RFC 6811](https://www.rfc-editor.org/rfc/rfc6811.html)).
- **Risky max length:** [RFC 9319](https://www.rfc-editor.org/rfc/rfc9319.html) advises against a max length that allows prefixes you don't announce.
- **Prefixes with no ROA at exchanges:** research published in April 2026, with AMS-IX and NAMEX, found that many exchange route servers check a prefix with no ROA only against lists built from AS-SETs, not which network is announcing it, so another network's announcement of it can get through ([APNIC Blog](https://blog.apnic.net/2026/04/15/exploring-the-blind-spot-of-ixps-route-servers/)). The same research found that AS-SETs bloated with private or inactive AS numbers make this worse.
- **AS-SET clean-up:** the private, documentation and reserved AS numbers listed in the [NLNOG BGP Filter Guide](https://bgpfilterguide.nlnog.net/guides/bogon_asns). The network's own AS number is never flagged.

## Run it from the command line

Use this if you want to save reports, compare them over time, or run checks from a script. You need Python 3.8 or newer and nothing else.

1. **Install Python** from [python.org](https://www.python.org/downloads/). On Windows, tick **Add python.exe to PATH** during installation.
2. **Download `route_check.py`** from this folder. Open the file on GitHub and click the download button at the top right of the code.
3. **Open a terminal in the folder where you saved it.** On Windows, open the folder in File Explorer, click the address bar, type `cmd` and press Enter.
4. **Run it with an AS number:**
   ```
   python route_check.py AS3333
   ```
   On some Windows computers, the command is `py` instead of `python`.

To keep the report, save it to a file:

```
python route_check.py AS3333 > report.txt
```

To get the results as data for a spreadsheet or for before-and-after comparisons, add `--json`.

Try it first on a small, well-kept network such as AS3333, the RIPE NCC's own network, then on your own.

## Example

This is the report for a made-up network that uses addresses and an AS number reserved for documentation:

```
Routing security check: AS64500 (Example Networks)
==================================================
Checked 2026-12-04 09:00 UTC, using IRR Explorer (NLNOG) and PeeringDB.
This tool only reads public data. Check every change before you make it.

SUMMARY
  Prefixes announced in BGP:           4
  RPKI valid / invalid / no ROA:       2 / 1 / 1
  Route object in the right registry:  2 of 4
  Risky ROAs (max length too long):    1
  AS-SET in PeeringDB:                 AS-EXAMPLE

PREFIXES ANNOUNCED BY AS64500
  Prefix                     RPKI       Route object in        Address space from
  192.0.2.0/24               invalid    none                   AFRINIC
  198.51.100.0/24            valid      AFRINIC                AFRINIC
  203.0.113.0/24             no ROA     RADB                   AFRINIC
  2001:db8::/32              valid      AFRINIC                AFRINIC

WHAT TO FIX, MOST IMPORTANT FIRST
  1. URGENT: 192.0.2.0/24 is RPKI invalid
     The ROA covering this space names a different AS (192.0.2.0/24, AS64501, max length
     /24). Networks that validate RPKI drop this route. If AS64500 should announce it, the
     holder of the address space must add a ROA for 192.0.2.0/24, origin AS64500, max length
     /24. If AS64500 should not announce it, stop announcing it.

  2. Create ROAs for prefixes that have none
     Use one ROA per prefix you announce, with max length equal to its own length. Without a
     ROA, a prefix is also exposed at internet exchanges: many route servers then only check
     that it appears in a list built from AS-SETs, not which network is announcing it, so
     someone else's announcement of it can get through. Only the organisation that holds the
     address space can create its ROAs; if your upstream gave you this space, ask them.
     Prefix                     Origin       Max length  Address space from
     203.0.113.0/24             AS64500      /24         AFRINIC
     For AFRINIC space, create them in MyAFRINIC (my.afrinic.net) > Resources > Resource
     Certification > Issue ROA's. For other space, use that registry's portal.

  3. Risky ROA: 2001:db8::/32, AS64500, max length /48
     This ROA allows 131,071 different prefixes, but you announce 1 of them. Someone could
     announce one of the others with your AS number as the origin, and it would look valid.
     Replace it with ROAs for exactly what you announce: 2001:db8::/32 (max /32). Create the
     new ROAs first, check they show as valid, then remove the old one. Keep the wide ROA
     only if you need to announce more specific routes at short notice, for example for DDoS
     protection.

  4. Create route objects
     Peers build filters from route objects, so a prefix without one can be filtered out.
     For AFRINIC space, use AFRINIC WHOIS (whois.afrinic.net) > Create Object and choose
     route (IPv4) or route6 (IPv6). For other space, use that registry's database. Create
     one for each of these:
     192.0.2.0/24               origin AS64500      in AFRINIC

  5. Route object in the wrong registry: 203.0.113.0/24
     Found only in RADB. The registry that holds this space is AFRINIC, so create the route
     object there too.

  6. AS-SET AS-EXAMPLE
     Found in AFRINIC, but AS64500 itself is not a member. Peers filtering from this AS-SET
     may drop your own prefixes. Add AS64500 to its members.

  7. AS-SET AS-EXAMPLE includes private or reserved AS numbers
     It lists AS64501. These numbers are private or reserved and should never be used on the
     internet. Peers and exchange route servers build filters from your AS-SET, so extra
     numbers make those filters accept more than they should. Remove them from the AS-SET.

IRR EXPLORER'S OWN NOTES
  - 192.0.2.0/24: No route objects match DFZ origin
  - 192.0.2.0/24: RPKI origin does not match BGP origin
  - 203.0.113.0/24: Expected route object in AFRINIC, but only found in other IRRs
  - 203.0.113.0/24: No (covering) RPKI ROA found for route objects

LINKS
  This network in IRR Explorer:  https://irrexplorer.nlnog.net/asn/AS64500
  AFRINIC RPKI guide:            https://afrinic.net/support/rpki
  AFRINIC IRR guide:             https://afrinic.net/irr-guide
```

## Things it can't do

- **It can't tell who holds the address space.** Only the organisation that holds a block can create its ROAs. If your upstream gave you your addresses, they create the ROAs.
- **It sees BGP the way IRR Explorer does**, from a copy of the global routing table. A brand-new announcement may take a while to show up.
- **Very large networks can time out.** For a network with thousands of prefixes, IRR Explorer may take longer than it allows, and you'll see a "took too long" message. The tool is built for the small and medium networks this lab is for.
- **It doesn't check whether your own routers drop invalid routes.** That's route origin validation, which is Exercise 2 of this lab.
- **Its suggestions are a starting point.** Check each one before you change anything.

## Please use it kindly

The data is public, so you can check any network. If you find a problem in someone else's network, tell them privately rather than posting it.

Each run sends one request to PeeringDB and one or two to IRR Explorer. Please don't run it in a loop.

## Similar tools

- **RIPE NCC's and APNIC's member portals** suggest ROAs from BGP data, for their own members.
- **[Krill](https://krill.docs.nlnetlabs.nl/en/latest/manage-roas.html)**, NLnet Labs' free software for running your own RPKI certificate authority, flags ROAs that are "too permissive" or "not seen" in BGP. That's the same idea as this tool's risky and unused ROA checks. Running your own certificate authority needs your registry to offer delegated RPKI, and AFRINIC didn't in the [NRO's December 2025 comparison](https://www.nro.net/technical-coordination/nro-rpki-program/joint-rpki-baseline-documents/overview-of-rpki-services-and-features-offered-by-each-rir/).
- **IRR Explorer and bgp.tools** show a network's RPKI and registry status, but they don't suggest which ROAs to create.

## Where the data comes from

- [IRR Explorer](https://irrexplorer.nlnog.net), run by NLNOG. It brings together BGP data, the routing registries and RPKI. Its development was part-funded by the RIPE NCC Community Projects Fund and the Internet Society.
- [PeeringDB](https://www.peeringdb.com), for each network's AS-SET.

## Tests

The tests use made-up data shaped like IRR Explorer's answers, so they run without internet access:

```
python -m unittest test_route_check.py
```
