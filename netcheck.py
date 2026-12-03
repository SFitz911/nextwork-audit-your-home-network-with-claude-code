#!/usr/bin/env python3
"""netcheck: a read-only privacy check of my own home router, written from scratch.

It only ever looks at one host: the default gateway, and only if that gateway is a private (RFC 1918) address.
There is no way to pass a target; any argument that looks like one is refused. Probes are connect-and-close TCP,
one SSDP search, and read-only UPnP queries. Nothing on the router is changed.

The report keeps no SSIDs, BSSIDs, client addresses or mapping names: only counts and states. Each run is compared
with the previous saved report.

usage: netcheck.py [--dns-encrypted yes|no|unknown] [--watch SECONDS --runs N] [--report FILE]
"""
import argparse, ipaddress, json, re, socket, subprocess, sys, time, urllib.request
from pathlib import Path

PORTS = {22: ("ssh", 5), 23: ("telnet", 30), 80: ("web admin over plain http", 5), 443: ("web admin over https", 0), 7547: ("ISP remote management (TR-069)", 20)}
UNKNOWN = "unknown"
RFC1918 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

def gateway():
    out = subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True, text=True).stdout
    routes = json.loads(out or "[]")
    gw = routes[0].get("gateway") if routes else None
    if not gw: sys.exit("No default gateway found, so there is nothing safe to check.")
    # Explicit RFC 1918 ranges. ipaddress's is_private also accepts documentation and other special ranges
    # (e.g. 203.0.113.0/24), which my first boundary test caught.
    if not any(ipaddress.ip_address(gw) in ipaddress.ip_network(n) for n in RFC1918):
        sys.exit("Refusing: the default gateway is not an RFC 1918 private address, so it may not be my router.")
    return gw

def tcp_open(host, port):
    try:
        with socket.create_connection((host, port), timeout=1.0): return True
    except OSError: return False

def upnp_mappings(gw):
    """SSDP search for an Internet Gateway Device on the gateway, then count port mappings with read-only calls."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    s.sendto(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n", ("239.255.255.250", 1900))
    try:
        while True:
            data, (src, _) = s.recvfrom(4096)
            if src == gw: break
    except socket.timeout: return None   # no IGD answered: UPnP off, or hidden
    loc = re.search(rb"(?im)^location:\s*(\S+)", data).group(1).decode()
    if not loc.startswith(f"http://{gw}:"): return UNKNOWN   # description lives elsewhere: don't follow it
    desc = urllib.request.urlopen(loc, timeout=3).read().decode()
    m = re.search(r"WANIPConnection:1</serviceType>.*?<controlURL>([^<]+)</controlURL>", desc, re.S)
    if not m: return UNKNOWN
    ctl = loc.split("/", 3)[0] + "//" + loc.split("/", 3)[2] + m.group(1); n = 0
    while n < 64:
        body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:GetGenericPortMappingEntry xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewPortMappingIndex>{n}</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>').encode()
        req = urllib.request.Request(ctl, body, {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": '"urn:schemas-upnp-org:service:WANIPConnection:1#GetGenericPortMappingEntry"'})
        try: urllib.request.urlopen(req, timeout=3).read()
        except urllib.error.HTTPError: break   # 713 / array index out of range = no more entries
        n += 1
    return n

def wifi():
    try:
        rows = subprocess.run(["nmcli", "-t", "-m", "multiline", "-f", "ACTIVE,CHAN,SECURITY", "device", "wifi", "list"], capture_output=True, text=True, timeout=10).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired): return {"security": UNKNOWN, "same_channel_aps": UNKNOWN}
    nets, cur = [], {}
    for line in rows.splitlines():
        k, _, v = line.partition(":")
        if k == "ACTIVE" and cur: nets.append(cur); cur = {}
        cur[k] = v
    if cur: nets.append(cur)
    mine = next((n for n in nets if n.get("ACTIVE") == "yes"), None)
    if not mine: return {"security": UNKNOWN, "same_channel_aps": UNKNOWN}
    sec = mine.get("SECURITY", "")
    # The scan list's SECURITY is what the AP advertises. WPA3 on offer counts as modern; WPA1 or WEP on offer is legacy.
    level = "legacy" if re.search(r"WEP|WPA1", sec) else "modern" if "WPA3" in sec else "wpa2" if "WPA2" in sec else "open" if not sec or sec == "--" else UNKNOWN
    return {"security": level, "same_channel_aps": sum(1 for n in nets if n is not mine and n.get("CHAN") == mine.get("CHAN"))}

def run(dns):
    gw = gateway()
    checks = {f"tcp_{p}": ("open" if tcp_open(gw, p) else "closed") for p in PORTS}
    m = upnp_mappings(gw)
    checks["upnp"] = "off" if m is None else UNKNOWN if m == UNKNOWN else f"on, {m} mappings"
    checks.update({f"wifi_{k}": v for k, v in wifi().items()})
    checks["dns_encrypted"] = dns
    return checks

def score(c):
    """100 minus my own penalties. Unknown costs nothing but lowers coverage, so it can't pass for a clean result."""
    pen = sum(w for p, (_, w) in PORTS.items() if c[f"tcp_{p}"] == "open")
    if c["upnp"].startswith("on"): pen += 10 + 5 * min(4, int(c["upnp"].split()[1]))
    pen += {"open": 40, "legacy": 25, "wpa2": 5, "modern": 0}.get(c["wifi_security"], 0)
    if isinstance(c["wifi_same_channel_aps"], int): pen += min(10, 3 * c["wifi_same_channel_aps"])
    pen += {"no": 10}.get(c["dns_encrypted"], 0)
    known = sum(v != UNKNOWN for v in c.values())
    return max(0, 100 - pen), round(100 * known / len(c))

ADVICE = {"tcp_23": "Turn off telnet on the router; nothing at home should need it.",
          "tcp_7547": "Ask the ISP whether remote management must stay on; if not, turn it off.",
          "tcp_80": "Use the router's https admin page if it has one, and turn off plain http admin.",
          "upnp": "Check each UPnP mapping belongs to a device you recognise, then turn UPnP off if nothing needs it.",
          "wifi_security": "Switch Wi-Fi to WPA3 (or WPA2/WPA3 mixed) and drop WPA1/WEP.",
          "wifi_same_channel_aps": "Move the router to a quieter channel (1, 6 or 11 on 2.4 GHz)."}

def worst(c):
    bad = [k for k in ("tcp_23", "wifi_security", "tcp_7547", "upnp", "tcp_80", "wifi_same_channel_aps")
           if (k.startswith("tcp") and c[k] == "open") or (k == "upnp" and c[k].startswith("on"))
           or (k == "wifi_security" and c[k] in ("open", "legacy")) or (k == "wifi_same_channel_aps" and isinstance(c[k], int) and c[k] >= 2)]
    return [ADVICE[k] for k in bad[:3]]

def show(c, prev):
    s, cov = score(c)
    print(f"netcheck: gateway <private, not printed> | score {s}/100 | evidence {cov}%")
    for k, v in c.items(): print(f"  {k:24} {v}")
    if prev:
        ps, _ = score(prev["checks"]); changed = {k: (prev["checks"].get(k), v) for k, v in c.items() if prev["checks"].get(k) != v}
        print(f"compared with last saved report: {ps} -> {s} ({s - ps:+d})")
        for k, (a, b) in changed.items(): print(f"  changed {k}: {a} -> {b}")
    for i, a in enumerate(worst(c), 1): print(f"fix {i}: {a}")

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--dns-encrypted", choices=["yes", "no", UNKNOWN], default=UNKNOWN)
    ap.add_argument("--watch", type=float); ap.add_argument("--runs", type=int, default=0); ap.add_argument("--report", default="netcheck-report.json")
    ap.add_argument("target", nargs="?")
    a = ap.parse_args()
    if a.target: sys.exit("Refusing: netcheck never takes a target. It only checks this machine's private default gateway.")
    rp = Path(a.report)
    if a.watch:
        last, n = None, 0
        while a.runs == 0 or n < a.runs:
            c = run(a.dns_encrypted); n += 1; t = time.strftime("%H:%M:%S")
            if last is None: print(f"[{t}] baseline: score {score(c)[0]}")
            else:
                diff = {k: (last[k], v) for k, v in c.items() if last[k] != v}
                print(f"[{t}] " + ("; ".join(f"CHANGED {k}: {x} -> {y}" for k, (x, y) in diff.items()) if diff else "no change"), flush=True)
            last = c
            if a.runs == 0 or n < a.runs: time.sleep(a.watch)
        return
    prev = json.loads(rp.read_text()) if rp.exists() else None
    c = run(a.dns_encrypted); show(c, prev)
    if prev: Path(str(rp).replace(".json", ".previous.json")).write_text(json.dumps(prev, indent=1))
    rp.write_text(json.dumps({"saved": time.strftime("%Y-%m-%d %H:%M"), "checks": c, "score": score(c)[0]}, indent=1))

if __name__ == "__main__":
    main()
