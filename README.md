# Routing Security Lab: Safer Peering on MikroTik

Hands-on exercises for network engineers who peer at internet exchanges. Everything runs on a laptop with free tools, so you can practise without touching a production network.

Tested on RouterOS 7.24.6 (MikroTik CHR in VirtualBox), December 2026.

## Why I built this

I'm a network security engineer at an internet service provider in Nigeria. In November 2026 I checked PeeringDB and found that only 47 of the 92 Nigerian networks listed there publish an AS-SET, the record their peers need to build route filters. People I work with say the hard part isn't the theory. It's seeing how prefixes and filters actually behave on a router. These exercises are how I practise that, and I want other engineers to be able to practise it too.

## What you need

- A laptop with [VirtualBox](https://www.virtualbox.org/)
- MikroTik's Cloud Hosted Router (CHR) 7.24.6 as a VDI image (the VirtualBox format), from [mikrotik.com/download](https://mikrotik.com/download)

The free CHR licence keeps every RouterOS feature and limits each interface to 1 Mbps upload. That's plenty for this lab.

I first tried GNS3, but its MikroTik appliance needs hardware acceleration (KVM) inside the GNS3 VM, and the install got stuck on "Checking for KVM support". Running the two routers straight in VirtualBox avoids that.

## The lab network

Two routers share one network, which plays the part of an internet exchange.

```
            exchange network "ixp-lan": 192.0.2.0/24

  +-----------------------+              +-----------------------+
  |  R1   your network    |  .1 ---- .2  |  R2   the peer        |
  |  AS 65001             |              |  AS 65002             |
  +-----------------------+              +-----------------------+
```

| Router | Role | AS | Exchange address | Announces |
|---|---|---|---|---|
| R1 | Your network | 65001 | 192.0.2.1/24 | Nothing in Exercise 1 |
| R2 | A peer at the exchange | 65002 | 192.0.2.2/24 | 198.51.100.0/24 (its own) and 203.0.113.0/24 (not its own) |

The addresses come from ranges reserved for documentation ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)) and the AS numbers from the private range ([RFC 6996](https://www.rfc-editor.org/rfc/rfc6996)), so nothing here can clash with the real internet.

## Setting up

1. Unzip the image and move `chr-7.24.6.vdi` into a folder you'll keep. VirtualBox uses the file where it is and doesn't copy it.
2. In VirtualBox, click **New**. Name it `R1` and choose Linux, Other Linux (64-bit). Leave ISO Image empty. Under "Specify virtual hardware", give it 512 MB and 1 processor. Under "Specify virtual hard disk", choose "Use an Existing Virtual Hard Disk File" and select the `.vdi`. Click Finish.
3. In R1's Settings, go to Network and set Adapter 1 to **Internal Network**, named `ixp-lan`.
4. Right-click R1 and choose **Clone**. Name it `R2`, pick "Generate new MAC addresses for all network adapters", and choose Full Clone.
5. Start both routers and log in as `admin` with an empty password. If RouterOS asks you to set a password, choose one you'll remember.
6. Name each router, so you always know which one you're typing on, and give it its exchange address.

   On R1:
   ```
   /system/identity/set name=R1
   /ip/address/add address=192.0.2.1/24 interface=ether1
   ```
   On R2:
   ```
   /system/identity/set name=R2
   /ip/address/add address=192.0.2.2/24 interface=ether1
   ```
7. On R1, check that the two can reach each other:
   ```
   /ping 192.0.2.2 count=3
   ```

If pasting doesn't work in the VirtualBox window, type the commands. Tab completes command words.

---

## Exercise 1: Filter what a peer sends you

At an exchange you may peer with dozens of networks. If one of them announces a prefix it doesn't own, by mistake (a route leak) or on purpose (a hijack), and you accept it, your traffic for that prefix goes to the wrong place. The fix is to accept from each peer only the prefixes it has registered.

In this exercise R2 announces its own prefix plus one that belongs to someone else, and you build the filter that stops it.

### 1. Set up the peer (R2)

```
/ip/route/add dst-address=198.51.100.0/24 blackhole
/ip/route/add dst-address=203.0.113.0/24 blackhole
/ip/firewall/address-list/add list=to-peers address=198.51.100.0/24
/ip/firewall/address-list/add list=to-peers address=203.0.113.0/24
/routing/bgp/instance/add name=bgp1 as=65002
/routing/bgp/connection/add name=to-R1 instance=bgp1 remote.address=192.0.2.1 remote.as=65001 local.role=ebgp output.network=to-peers
```

- RouterOS only announces a network that is in its routing table, so the two blackhole routes put both prefixes there. Any traffic that reaches R2 for them is dropped.
- The address list `to-peers` names the prefixes to announce, and `output.network` tells the session to announce that list.
- `remote.as=65001` means R2 only accepts a session from AS 65001.

### 2. Set up your network (R1), with no filter yet

```
/routing/bgp/instance/add name=bgp1 as=65001
/routing/bgp/connection/add name=to-R2 instance=bgp1 remote.address=192.0.2.2 remote.as=65002 local.role=ebgp
```

Wait a few seconds, then check that the session is up. It should be flagged `E` (established):

```
/routing/bgp/session/print
```

### 3. See the problem

On R1:

```
/ip/route/print where bgp
```

What I got:

```
Flags: D - DYNAMIC; A - ACTIVE; b - BGP
Columns: DST-ADDRESS, GATEWAY, ROUTING-TABLE, DISTANCE
    DST-ADDRESS      GATEWAY    ROUTING-TABLE  DISTANCE
DAb 198.51.100.0/24  192.0.2.2  main                 20
DAb 203.0.113.0/24   192.0.2.2  main                 20
```

R1 has accepted both routes, including 203.0.113.0/24, which isn't R2's. Now see what that does to traffic:

```
/ping 203.0.113.1 count=3
```

```
  SEQ HOST                                     SIZE TTL TIME       STATUS
    0 203.0.113.1                                                  timeout
    1 203.0.113.1                                                  timeout
    2 203.0.113.1                                                  timeout
    sent=3 received=0 packet-loss=100%
```

R1 sends the traffic to R2, and R2 drops it. On a real network, users would simply fail to reach anything in that prefix.

### 4. Look up what the peer has registered

Networks publish what they may announce in routing registries (IRR). The peer's records, shortened, look like this:

```
as-set:   AS-EXAMPLEPEER
members:  AS65002

route:    198.51.100.0/24
origin:   AS65002
```

The AS-SET lists the networks behind the peer (here, only its own), and the route object shows the prefix AS65002 may announce. So R2 may send you 198.51.100.0/24 and nothing else.

### 5. Build the filter on R1

```
/routing/filter/rule/add chain=from-R2 rule="if (dst in 198.51.100.0/24 && dst-len == 24) { accept }"
/routing/bgp/connection/set to-R2 input.filter=from-R2
/routing/bgp/session/refresh [find] afi=ip
```

- The rule accepts exactly 198.51.100.0/24: `dst in` matches the prefix, and `dst-len == 24` its length.
- There's no reject rule. In RouterOS 7, anything a filter chain doesn't accept is rejected by default.
- `input.filter` applies the chain to everything R2 sends. `refresh` asks R2 to send its routes again so they go through the new filter, and `afi=ip` says which routes: IPv4.

### 6. Check

```
/ip/route/print where bgp
```

```
Flags: D - DYNAMIC; A - ACTIVE; b - BGP
Columns: DST-ADDRESS, GATEWAY, ROUTING-TABLE, DISTANCE
    DST-ADDRESS      GATEWAY    ROUTING-TABLE  DISTANCE
DAb 198.51.100.0/24  192.0.2.2  main                 20
```

Only R2's own prefix is left. To see what happened to the other one:

```
/routing/route/print where bgp
```

What I got (shortened):

```
Ab 198.51.100.0/24  192.0.2.2  ip  main  20  40  10  192.0.2.2%ether1
Fb 203.0.113.0/24   192.0.2.2  ip  main  20  40  10  192.0.2.2%ether1
```

`F` means filtered: R1 still knows about 203.0.113.0/24 but won't use it. Finally, the ping again:

```
/ping 203.0.113.1 count=3
```

```
  SEQ HOST                                     SIZE TTL TIME       STATUS
    0                                                              no route ...
    1                                                              no route ...
    2                                                              no route ...
    sent=3 received=0 packet-loss=100%
```

It still fails, but the status has changed from `timeout` to `no route`. Before, R1 handed the traffic to R2, which dropped it. Now R1 doesn't send it to R2 at all. In this small lab R1 has no other path to 203.0.113.0/24. On a real network it would use its normal path to the prefix's real owner.

### Things that tripped me up

- `/routing/bgp/session/refresh` asks `afi:` if you leave it out. Type `ip`, or add `afi=ip` to the command. Leaving it empty cancels the command (`action cancelled`).
- RouterOS tells you where a typo is. `syntax error (line 1 column 13)` pointed straight at my `gbp` (instead of `bgp`), and `bad parameter interfacce` at a misspelt `interface`.
- If no BGP routes are left after Step 5, the prefix in your filter doesn't match what R2 announces. Check it digit for digit.

### Questions

<details>
<summary>1. You never wrote a reject rule. Why was 203.0.113.0/24 dropped?</summary>

In RouterOS 7, the default action of a routing filter chain is reject. Anything the chain doesn't accept is rejected.
</details>

<details>
<summary>2. R2 gets a new prefix and registers it. What has to happen before R1 accepts it?</summary>

R1's filter has to be updated from the registry. With many peers, that's done automatically and regularly with a tool such as bgpq4 (see below).
</details>

<details>
<summary>3. A peer publishes no AS-SET. What can you build its filter from?</summary>

Nothing reliable. You either accept everything it sends, which is unsafe, or keep a hand-made list from emails, which is easy to get wrong and doesn't scale. That's why every network that peers should publish an AS-SET.
</details>

### Doing this for many peers

Nobody types filters by hand for every peer. The free tool [bgpq4](https://github.com/bgp/bgpq4) reads a peer's AS-SET from the registries and prints the filter for you. For example, `bgpq4 -4 -K7 -l from-R2 AS-EXAMPLEPEER` prints RouterOS 7 configuration for every IPv4 prefix in that AS-SET. AS-EXAMPLEPEER is made up, so try it with a real network's AS-SET.

---

## Tools

- **[Route Check](https://blessing-igboanusi.github.io/routing-security-lab/check/)**: a plain-English routing security check for any network, in your browser. Give it an AS number and it tells you which prefixes have no ROA, which ROAs are risky, which route objects are missing, and whether your AS-SET works and is free of private or reserved AS numbers. It only reads public data. There's also a [command-line version](tools/README.md) that you can run on your own server every day. It alerts you by Telegram, a chat webhook or email when something in your records changes.

## Coming next

- Exercise 2: drop invalid routes with RPKI
- Exercise 3: check and fix your own network's routing records, using route_check

## Licence

MIT. You're free to use, change and host the lab and the tools, including inside your own network, as long as you keep the copyright notice. See [LICENSE](LICENSE).
