# proxy-ip-subnet-asn-group: which of my proxy IPs are in the same /24 or the same network?

Group them by /24 and by ASN. Two IPv4 addresses are in the same /24 when their first three numbers match (198.51.100.4 and 198.51.100.200); such addresses are routed as one block and nearly always run by the same operator, so a site that limits or blocks a range usually treats them together. The ASN (autonomous system number) is the network that announces the address to the internet, one level up: one ASN often holds many /24s. `subnet_group.py` reads a proxy list in the usual formats, optionally asks each proxy for the exit IP it really uses, and prints the groups, the ASN of each, duplicates, and a CIDR list for allowlists. It uses the Python standard library only and works offline with a free ip2asn table. Proxy302 maintains this tool and sells proxies. Our static residential (ISP) IPs cost $7.99 for 30 days or $0.50 for a one-day test, the same in every country ([prices](https://proxy302.com/pricing/)); the tool reads anyone's list.

> Maintained by [Proxy302](https://proxy302.com). MIT licensed. Tested on macOS with Python 3.9.6.

## Usage

```bash
git clone https://github.com/proxy302/proxy-ip-subnet-asn-group
cd proxy-ip-subnet-asn-group
python3 subnet_group.py my-proxies.txt                                   # /24 groups and duplicates only
python3 subnet_group.py my-proxies.txt --asn-db ip2asn-v4.tsv.gz --cidr  # add ASNs (offline) and a CIDR list
python3 subnet_group.py my-proxies.txt --whois                           # ASNs from Team Cymru instead
python3 subnet_group.py my-proxies.txt --exit-url https://api.ipify.org  # group the exit IPs, not the hosts
cat ips.txt | python3 subnet_group.py --asn-db ip2asn-v4.tsv.gz --json
```

Python 3.8 or later, nothing to install. One entry per line; lines starting with `#` and text after ` #` are ignored. Each line can be any of:

| Format | Example |
|---|---|
| `HOST:PORT:USER:PASS` | `192.0.2.10:8000:user1:pass1` (the password may contain `:` or `#`) |
| URL | `http://USER:PASS@HOST:PORT`, `socks5h://USER:PASS@HOST:PORT` (percent-encoded password) |
| `USER:PASS@HOST:PORT` | read as HTTP |
| `HOST:PORT`, `[IPv6]:PORT` | |
| a bare IPv4 or IPv6 address | |

| Option | What it does |
|---|---|
| `--asn-db FILE` | ASNs from an offline table in the iptoasn.com format (`.tsv` or `.tsv.gz`) |
| `--whois` | ASNs from Team Cymru's whois service (TCP port 43). This sends your IPs to Team Cymru |
| `--exit-url URL` | Connect through each proxy and read its exit IP from an IP echo such as `https://api.ipify.org` or `https://ipinfo.io/ip` |
| `--prefix4 N`, `--prefix6 N` | Group size (default /24 for IPv4, /48 for IPv6) |
| `--cidr` | Print the smallest list of CIDR blocks that covers exactly these IPs |
| `--json` | Machine-readable output |
| `--workers N`, `--timeout S`, `--cafile PEM` | Parallel requests for `--exit-url`, timeout, a certificate to trust for a test echo |

The exit code is 1 if any line could not be read or any proxy could not be reached, otherwise 0.

### Getting the ASN table

[iptoasn.com](https://iptoasn.com/) publishes `ip2asn-v4.tsv.gz` (about 9 MB), `ip2asn-v6.tsv.gz` and `ip2asn-combined.tsv.gz` under the Public Domain Dedication and License, refreshed regularly. Each line is `range_start`, `range_end`, `AS_number`, `country_code`, `AS_description`, separated by tabs; ranges with AS 0 are not routed and show as `-`. Download it yourself and pass the file as it is:

```bash
curl -O https://iptoasn.com/data/ip2asn-combined.tsv.gz
```

Nothing leaves your machine with `--asn-db`. With `--whois`, the addresses go to Team Cymru; with `--exit-url`, each proxy fetches the echo page you name.

## Example output

Recorded on 27 November 2026 on a Mac. `sample/proxies.txt` mixes the formats above and uses documentation addresses only (RFC 5737, RFC 2544, RFC 3849); `sample/ip2asn-sample.tsv` is a five-line table in the iptoasn format with documentation AS numbers (64496 to 64511), so this run is offline and repeatable:

```text
$ python3 subnet_group.py sample/proxies.txt --asn-db sample/ip2asn-sample.tsv --cidr
input     12 entries, 11 distinct IPs
grouping  IPv4 /24, IPv6 /48
asn       sample/ip2asn-sample.tsv

network           IPs   asn                             members (line: ip)
192.0.2.0/24        2*  AS64496 EXAMPLE-ISP-ONE (US)    2: 192.0.2.10, 3: 192.0.2.77
198.18.4.0/24       1   AS64500 EXAMPLE-ISP-THREE (DE)  8: 198.18.4.20, 10: 198.18.4.20
198.18.5.0/24       1   AS64500 EXAMPLE-ISP-THREE (DE)  9: 198.18.5.21
198.51.100.0/24     2*  AS64496 EXAMPLE-ISP-ONE (US)    4: 198.51.100.4, 5: 198.51.100.200
203.0.113.0/24      2*  AS64511 EXAMPLE-ISP-TWO (GB)    7: 203.0.113.8, 6: 203.0.113.9
2001:db8:10::/48    2*  AS64501 EXAMPLE-ISP-FOUR (JP)   11: 2001:db8:10::5, 12: 2001:db8:10::99
2001:db8:77::/48    1   AS64501 EXAMPLE-ISP-FOUR (JP)   13: 2001:db8:77::1

by ASN
  AS64496 EXAMPLE-ISP-ONE (US)    4 IPs in 2 networks
  AS64501 EXAMPLE-ISP-FOUR (JP)   3 IPs in 2 networks
  AS64500 EXAMPLE-ISP-THREE (DE)  2 IPs in 2 networks
  AS64511 EXAMPLE-ISP-TWO (GB)    2 IPs in 1 network

summary   11 IPs in 7 networks (5 IPv4 /24, 2 IPv6 /48), 4 ASNs; 4 networks hold more than one IP (marked *)
          198.18.4.20 appears on lines 8, 10

CIDR list covering exactly these IPs
  192.0.2.10/32
  192.0.2.77/32
  198.18.4.20/32
  198.18.5.21/32
  198.51.100.4/32
  198.51.100.200/32
  203.0.113.8/31
  2001:db8:10::5/128
  2001:db8:10::99/128
  2001:db8:77::1/128
```

Read it like this: lines 2 and 3 are one block, lines 4 and 5 another, and both blocks belong to the same network; lines 8 and 10 are the same address on two ports; 198.18.4.20 and 198.18.5.21 are in one network but different /24s; 203.0.113.8 and .9 are neighbours, so the allowlist needs one `/31` instead of two entries.

With real addresses and `--whois` (public DNS resolvers here, looked up live):

```text
$ printf '8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n' | python3 subnet_group.py --whois
input     5 entries, 5 distinct IPs
grouping  IPv4 /24, IPv6 /48
asn       Team Cymru whois

network     IPs   asn                                           members (line: ip)
1.0.0.0/24    1   AS13335 CLOUDFLARENET - Cloudflare, Inc., US  4: 1.0.0.1
1.1.1.0/24    1   AS13335 CLOUDFLARENET - Cloudflare, Inc., US  3: 1.1.1.1
8.8.4.0/24    1   AS15169 GOOGLE - Google LLC, US               2: 8.8.4.4
8.8.8.0/24    1   AS15169 GOOGLE - Google LLC, US               1: 8.8.8.8
9.9.9.0/24    1   AS19281 QUAD9-AS-1 - Quad9, US                5: 9.9.9.9

by ASN
  AS13335 CLOUDFLARENET - Cloudflare, Inc., US  2 IPs in 2 networks
  AS15169 GOOGLE - Google LLC, US               2 IPs in 2 networks
  AS19281 QUAD9-AS-1 - Quad9, US                1 IP in 1 network

summary   5 IPs in 5 networks (5 IPv4 /24, 0 IPv6 /48), 3 ASNs; 0 networks hold more than one IP
```

### The host you connect to is not always the exit

Some proxies are reached through a gateway name or address and send your traffic out from another IP. Grouping the gateway tells you nothing about the exits, so `--exit-url` connects through each proxy and groups what the echo page sees. Here three entries point at [mock-proxy-server](https://github.com/proxy302/mock-proxy-server) on this Mac (HTTP, SOCKS5 through the name `localhost`, and HTTP with a wrong password), and its built-in echo plays the IP echo:

```text
$ cat local.txt
http://alice:s3cret@127.0.0.1:27229
socks5h://alice:s3cret@localhost:27281
127.0.0.1:27229:alice:wrong

$ python3 subnet_group.py local.txt --exit-url http://127.0.0.1:27282/
input     3 entries, 1 distinct IP  (exit IPs via http://127.0.0.1:27282/)
grouping  IPv4 /24, IPv6 /48
asn       none (pass --asn-db or --whois)

network       IPs   asn  members (line: ip)
127.0.0.0/24    1   -    1: 127.0.0.1, 2: 127.0.0.1

summary   1 IP in 1 network (1 IPv4 /24, 0 IPv6 /48); 0 networks hold more than one IP
          127.0.0.1 appears on lines 1, 2

problems
  line 3 (127.0.0.1): got 'HTTP/1.1 407 Proxy Authentication Required'
```

On one machine every exit is 127.0.0.1; with real proxies you see each exit address. A rotating proxy gives a new exit on each connection, so `--exit-url` on rotating gateways shows only the exit of that moment.

## What to do with the groups

| You want to | Look at |
|---|---|
| Find out why several IPs failed at once | Whether they are in one /24 or one ASN. A range-level block or an outage at one network explains a group failing together |
| Retest after a site refuses one IP | The other IPs in the same /24 first; they are the likeliest to get the same answer |
| Keep a service running if one network has trouble (monitoring from several points, failover for an API client) | Spread the IPs across /24s, and across ASNs if you can |
| Put your IPs on a partner's or your own firewall allowlist | The `--cidr` list, or the /24s if the other side prefers ranges |
| Clean up a list | Duplicates: the same IP on two lines, often with two ports |

What the grouping does not tell you: whether an IP is residential, ISP or datacenter, whether it is on a blocklist, or what country a site will decide it is in. ASN names and countries come from routing registries and can lag behind real changes; recheck before acting on a single run.

## Related

- [How can I tell if a proxy IP is residential, ISP or datacenter?](https://github.com/proxy302/proxy-guides/blob/main/check-if-ip-is-residential/README.md)
- [proxy-dnsbl-check](https://github.com/proxy302/proxy-dnsbl-check): is an IP on a spam blocklist
- [ip-native-check](https://github.com/proxy302/ip-native-check): registration, geolocation and ASN countries for one IP
- [proxy-list-format-converter](https://github.com/proxy302/proxy-list-format-converter) · [proxy-list-health-check](https://github.com/proxy302/proxy-list-health-check)

*Facts checked 27 November 2026.*
