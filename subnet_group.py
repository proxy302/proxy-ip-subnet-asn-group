#!/usr/bin/env python3
"""subnet_group.py: which of my proxy IPs sit in the same /24 or the same network?

Reads a list of proxies in the usual formats (or bare IPs), finds each IP,
optionally the exit IP each proxy really uses, and groups them by /24 (IPv4)
or /48 (IPv6) and by ASN, using an offline ip2asn table or Team Cymru's whois.

Standard library only, Python 3.8+. MIT licensed, maintained by Proxy302.
"""
import argparse
import base64
import bisect
import concurrent.futures
import gzip
import ipaddress
import json
import re
import socket
import struct
import sys
from collections import defaultdict
from urllib.parse import unquote, urlsplit

VERSION = "1.0"


# ---------------------------------------------------------------- reading the list

def parse_line(line):
    """Return (host, port, proxy dict or None). Accepts URL, user:pass@host:port,
    host:port:user:pass, host:port, [v6]:port, a bare IPv4 or IPv6 address."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    s = re.split(r"\s+#", s, 1)[0].strip()  # trailing comment; a '#' inside a password is kept
    try:  # bare IP
        return {"host": str(ipaddress.ip_address(s.strip("[]"))), "port": None, "proxy": None}
    except ValueError:
        pass
    if "://" not in s:
        if "@" in s:
            s = "http://" + s
        elif s.startswith("["):
            s = "http://" + s
        else:
            parts = s.split(":", 3)
            if len(parts) == 4:  # host:port:user:pass, the password may hold ':' or '#'
                if not parts[1].isdigit():
                    raise ValueError("cannot read %r" % line.strip())
                return {"host": parts[0], "port": int(parts[1]),
                        "proxy": {"scheme": "http", "host": parts[0], "port": int(parts[1]),
                                  "user": parts[2], "password": parts[3]}}
            elif len(parts) == 2:
                s = "http://" + s
            else:
                raise ValueError("cannot read %r" % line.strip())
    u = urlsplit(s)
    if not u.hostname:
        raise ValueError("no host in %r" % line.strip())
    proxy = None
    if u.port and u.scheme in ("http", "socks5", "socks5h"):
        proxy = {"scheme": u.scheme, "host": u.hostname, "port": u.port,
                 "user": unquote(u.username) if u.username else None,
                 "password": unquote(u.password) if u.password else ""}
    return {"host": u.hostname, "port": u.port, "proxy": proxy}


def resolve(host):
    try:
        return str(ipaddress.ip_address(host)), False
    except ValueError:
        infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
        v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
        return (v4 or [infos[0][4][0]])[0], True


# ---------------------------------------------------------------- exit IP through a proxy

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("proxy closed the connection")
        buf += chunk
    return buf


def exit_ip(proxy, url, timeout, cafile=None):
    """GET url through proxy and return the first IP address in the answer."""
    import ssl
    u = urlsplit(url)
    https = u.scheme == "https"
    host, port = u.hostname, u.port or (443 if https else 80)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    hosthdr = host if u.port is None else "%s:%d" % (host, port)
    auth = None
    if proxy["user"]:
        auth = "Basic " + base64.b64encode(("%s:%s" % (proxy["user"], proxy["password"])).encode()).decode()
    sock = socket.create_connection((proxy["host"], proxy["port"]), timeout=timeout)
    try:
        target = path
        if proxy["scheme"] == "http":
            if https:
                req = "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n" % (host, port, host, port)
                if auth:
                    req += "Proxy-Authorization: %s\r\n" % auth
                sock.sendall((req + "\r\n").encode())
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise OSError("proxy closed the connection after CONNECT")
                    head += chunk
                status = head.split(b"\r\n", 1)[0].decode("latin-1")
                if " 200" not in status:
                    raise OSError("CONNECT refused: " + status)
            else:
                target = url
        else:
            methods = [0, 2] if proxy["user"] else [0]
            sock.sendall(bytes([5, len(methods)] + methods))
            method = recv_exact(sock, 2)[1]
            if method == 2:
                us, pw = proxy["user"].encode(), proxy["password"].encode()
                sock.sendall(bytes([1, len(us)]) + us + bytes([len(pw)]) + pw)
                if recv_exact(sock, 2)[1] != 0:
                    raise OSError("SOCKS5 login refused")
            elif method != 0:
                raise OSError("SOCKS5 proxy offered no usable login method")
            if proxy["scheme"] == "socks5h":
                addr = bytes([3, len(host)]) + host.encode()
            else:
                ip = ipaddress.ip_address(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)[0][4][0])
                addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
            sock.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", port))
            rep = recv_exact(sock, 4)
            if rep[1] != 0:
                raise OSError("SOCKS5 connect failed, reply 0x%02x" % rep[1])
            skip = {1: 4, 4: 16}.get(rep[3])
            if skip is None:
                skip = recv_exact(sock, 1)[0]
            recv_exact(sock, skip + 2)
        if https:
            sock = ssl.create_default_context(cafile=cafile).wrap_socket(sock, server_hostname=host)
        req = "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: subnet-group/%s\r\nAccept: */*\r\nConnection: close\r\n" % (
            target, hosthdr, VERSION)
        if auth and target == url:
            req += "Proxy-Authorization: %s\r\n" % auth
        sock.sendall((req + "\r\n").encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0].decode("latin-1")
        if " 200" not in status:  # do not wait for the proxy to close after a 407 or 502
            raise OSError("got %r" % (status or "no answer"))
        m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
        want = int(m.group(1)) if m else 1 << 20
        while len(body) < want:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
    finally:
        sock.close()
    return first_ip(body.decode("utf-8", "replace"), url)


def first_ip(text, url):
    """Plain-text echoes answer with the IP; JSON ones put it under ip, origin, query or peer."""
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            for key in ("ip", "origin", "query", "peer", "address"):
                if isinstance(obj.get(key), str):
                    return str(ipaddress.ip_address(obj[key].split(",")[0].strip()))
    except ValueError:
        pass
    m = re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text)
    if m:
        try:
            return str(ipaddress.ip_address(m.group(0)))
        except ValueError:
            pass
    for token in re.findall(r"[0-9A-Fa-f:]{3,39}", text):
        if token.count(":") >= 2:
            try:
                return str(ipaddress.ip_address(token))
            except ValueError:
                continue
    raise OSError("no IP address in the answer from %s" % url)


# ---------------------------------------------------------------- ASN lookups

class Ip2Asn:
    """iptoasn.com format: range_start, range_end, AS_number, country_code, AS_description (tab separated)."""

    def __init__(self, path):
        opener = gzip.open if path.endswith(".gz") else open
        rows = {4: [], 6: []}
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 5:
                    continue
                try:
                    a, b = ipaddress.ip_address(parts[0]), ipaddress.ip_address(parts[1])
                except ValueError:
                    continue
                rows[a.version].append((int(a), int(b), int(parts[2]), parts[3], parts[4]))
        self.rows = {}
        self.starts = {}
        for v, r in rows.items():
            r.sort()
            self.rows[v] = r
            self.starts[v] = [x[0] for x in r]
        self.name = path

    def lookup(self, ips):
        out = {}
        for ip in ips:
            a = ipaddress.ip_address(ip)
            r, st = self.rows[a.version], self.starts[a.version]
            i = bisect.bisect_right(st, int(a)) - 1
            if i >= 0 and r[i][0] <= int(a) <= r[i][1] and r[i][2] != 0:
                out[ip] = {"asn": r[i][2], "cc": r[i][3], "name": r[i][4], "prefix": None}
        return out


def cymru_lookup(ips, timeout):
    """Team Cymru bulk whois (whois.cymru.com, TCP 43): AS, BGP prefix, country, AS name."""
    query = "begin\nverbose\n" + "\n".join(ips) + "\nend\n"
    sock = socket.create_connection(("whois.cymru.com", 43), timeout=timeout)
    try:
        sock.sendall(query.encode())
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    out = {}
    for line in data.decode("utf-8", "replace").splitlines():
        f = [x.strip() for x in line.split("|")]
        if len(f) < 7 or not f[0].isdigit():
            continue
        name = f[6]
        out[f[1]] = {"asn": int(f[0]), "cc": f[3], "name": name, "prefix": f[2]}
    return out


# ---------------------------------------------------------------- main

def plural(n, word, many=None):
    return "%d %s" % (n, word if n == 1 else (many or word + "s"))


def main():
    ap = argparse.ArgumentParser(description="Group proxy IPs by /24 (or /48) and by ASN.")
    ap.add_argument("file", nargs="?", default="-", help="list of proxies or IPs, one per line (default: stdin)")
    ap.add_argument("--asn-db", metavar="TSV", help="offline ip2asn table (iptoasn.com format, .tsv or .tsv.gz)")
    ap.add_argument("--whois", action="store_true", help="look up ASNs with Team Cymru's whois instead (sends the IPs there)")
    ap.add_argument("--exit-url", metavar="URL", help="fetch each proxy's real exit IP from this URL (an IP echo)")
    ap.add_argument("--cafile", metavar="PEM", help="trust this certificate for an https:// --exit-url (tests)")
    ap.add_argument("--prefix4", type=int, default=24, help="IPv4 prefix length to group by (default 24)")
    ap.add_argument("--prefix6", type=int, default=48, help="IPv6 prefix length to group by (default 48)")
    ap.add_argument("--cidr", action="store_true", help="also print the smallest CIDR list that covers exactly these IPs")
    ap.add_argument("--json", action="store_true", help="print JSON instead of tables")
    ap.add_argument("--workers", type=int, default=8, help="parallel requests for --exit-url (default 8)")
    ap.add_argument("--timeout", type=float, default=15, help="seconds per network request (default 15)")
    a = ap.parse_args()

    text = sys.stdin.read() if a.file == "-" else open(a.file, encoding="utf-8").read()
    entries, problems = [], []
    for n, line in enumerate(text.splitlines(), 1):
        try:
            e = parse_line(line)
        except ValueError as err:
            problems.append("line %d: %s" % (n, err))
            continue
        if e:
            e["line"] = n
            entries.append(e)

    def find_ip(e):
        if a.exit_url:
            if not e["proxy"]:
                raise OSError("no port, cannot use it as a proxy")
            return exit_ip(e["proxy"], a.exit_url, a.timeout, a.cafile), "exit"
        ip, resolved = resolve(e["host"])
        return ip, ("dns" if resolved else "listed")

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        futures = {pool.submit(find_ip, e): e for e in entries}
        for fut in concurrent.futures.as_completed(futures):
            e = futures[fut]
            try:
                e["ip"], e["source"] = fut.result()
            except (OSError, ValueError) as err:
                e["ip"] = None
                problems.append("line %d (%s): %s" % (e["line"], e["host"], err))

    good = sorted((e for e in entries if e["ip"]), key=lambda e: (ipaddress.ip_address(e["ip"]).version, int(ipaddress.ip_address(e["ip"]))))
    ips = sorted({e["ip"] for e in good}, key=lambda x: (ipaddress.ip_address(x).version, int(ipaddress.ip_address(x))))

    asn = {}
    asn_source = "none (pass --asn-db or --whois)"
    if a.asn_db:
        db = Ip2Asn(a.asn_db)
        asn = db.lookup(ips)
        asn_source = a.asn_db
    elif a.whois and ips:
        asn = cymru_lookup(ips, a.timeout)
        asn_source = "Team Cymru whois"

    def net_of(ip):
        addr = ipaddress.ip_address(ip)
        plen = a.prefix4 if addr.version == 4 else a.prefix6
        return ipaddress.ip_network("%s/%d" % (ip, plen), strict=False)

    by_net = defaultdict(list)
    for e in good:
        by_net[net_of(e["ip"])].append(e)
    by_asn = defaultdict(set)
    for ip in ips:
        key = asn[ip]["asn"] if ip in asn else None
        by_asn[key].add(ip)

    def asn_label(ip):
        if ip not in asn:
            return "-"
        if asn[ip]["prefix"]:  # whois: the AS name already ends with its country
            return "AS%d %s" % (asn[ip]["asn"], asn[ip]["name"])
        return "AS%d %s (%s)" % (asn[ip]["asn"], asn[ip]["name"], asn[ip]["cc"])

    if a.json:
        print(json.dumps({
            "groups": [{"network": str(net), "ips": sorted({x["ip"] for x in es}),
                        "lines": [x["line"] for x in es], "asn": asn.get(es[0]["ip"])}
                       for net, es in sorted(by_net.items(), key=lambda kv: (kv[0].version, kv[0]))],
            "problems": problems,
        }, indent=1))
        return 1 if problems else 0

    v4n = sum(1 for n in by_net if n.version == 4)
    v6n = len(by_net) - v4n
    print("input     %s, %s%s" % (plural(len(entries), "entry", "entries"), plural(len(ips), "distinct IP"),
          "  (exit IPs via %s)" % a.exit_url if a.exit_url else ""))
    print("grouping  IPv4 /%d, IPv6 /%d" % (a.prefix4, a.prefix6))
    print("asn       %s\n" % asn_source)

    w = max([len(str(n)) for n in by_net] + [7])
    aw = max([len(asn_label(ip)) for ip in ips] + [3])
    print("%-*s  %3s   %-*s  %s" % (w, "network", "IPs", aw, "asn", "members (line: ip)"))
    for net, es in sorted(by_net.items(), key=lambda kv: (kv[0].version, kv[0])):
        distinct = sorted({x["ip"] for x in es}, key=lambda x: int(ipaddress.ip_address(x)))
        mark = "*" if len(distinct) > 1 else " "
        members = ", ".join("%d: %s%s" % (x["line"], x["ip"], " (dns)" if x["source"] == "dns" else "") for x in es)
        print("%-*s  %3d%s  %-*s  %s" % (w, net, len(distinct), mark, aw, asn_label(distinct[0]), members))

    if asn:
        print("\nby ASN")
        for key, members in sorted(by_asn.items(), key=lambda kv: (-len(kv[1]), kv[0] or 0)):
            nets = {net_of(ip) for ip in members}
            name = asn_label(next(iter(members))) if key is not None else "not in the table"
            print("  %-*s  %d IP%s in %d network%s" % (aw, name, len(members), "" if len(members) == 1 else "s",
                                                      len(nets), "" if len(nets) == 1 else "s"))

    crowded = [n for n, es in by_net.items() if len({x["ip"] for x in es}) > 1]
    dup = [e for e in good if sum(1 for x in good if x["ip"] == e["ip"]) > 1]
    print("\nsummary   %s in %s (%d IPv4 /%d, %d IPv6 /%d)%s; %s more than one IP%s"
          % (plural(len(ips), "IP"), plural(len(by_net), "network"), v4n, a.prefix4, v6n, a.prefix6,
             (", " + plural(len([k for k in by_asn if k is not None]), "ASN")) if asn else "",
             "1 network holds" if len(crowded) == 1 else "%d networks hold" % len(crowded),
             " (marked *)" if crowded else ""))
    if dup:
        seen = defaultdict(list)
        for e in dup:
            seen[e["ip"]].append(str(e["line"]))
        for ip, lines in seen.items():
            print("          %s appears on lines %s" % (ip, ", ".join(lines)))

    if a.cidr:
        print("\nCIDR list covering exactly these IPs")
        for v in (4, 6):
            addrs = [ipaddress.ip_network(ip) for ip in ips if ipaddress.ip_address(ip).version == v]
            for n in ipaddress.collapse_addresses(addrs):
                print("  %s" % n)

    if problems:
        print("\nproblems")
        for p in problems:
            print("  " + p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
