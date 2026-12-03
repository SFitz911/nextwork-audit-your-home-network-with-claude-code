"""A pretend home router for the audit lab. It runs inside the `nwrouter` network namespace at 192.168.50.1.

It reads lab/router_state.json on every request, so a "router setting change" is an edit to that file followed by
`lab.sh restart`. It offers:
  * TCP 80: a tiny admin page (always on)
  * TCP 23: telnet (accept and close) when state.telnet is true
  * TCP 22 / 7547: closed (nothing listens)
  * SSDP on UDP 1900 + a UPnP IGD description/SOAP service on TCP 5000 when state.upnp is true,
    answering only GetGenericPortMappingEntry (anything else gets fault 401 Invalid Action).
"""
import json, socket, socketserver, struct, threading, http.server
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATE = HERE / "router_state.json"
IP = "192.168.50.1"

def state():
    return json.loads(STATE.read_text())

class Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

class Admin(Quiet):
    def do_GET(self):
        body = b"<html><body><h1>Lab Router</h1><p>Admin login (lab mock)</p></body></html>"
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

DESC = f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Lab Router</friendlyName><UDN>uuid:lab-igd</UDN>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><UDN>uuid:lab-wan</UDN>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><UDN>uuid:lab-wanconn</UDN>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>/ctl/IPConn</controlURL><eventSubURL>/evt/IPConn</eventSubURL><SCPDURL>/WANIPCn.xml</SCPDURL></service></serviceList>
</device></deviceList></device></deviceList></device></root>"""

SCPD = """<?xml version="1.0"?><scpd xmlns="urn:schemas-upnp-org:service-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><actionList>
<action><name>GetGenericPortMappingEntry</name></action></actionList><serviceStateTable/></scpd>"""

def envelope(inner):
    return ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>' + inner + '</s:Body></s:Envelope>').encode()

def fault(code, text):
    return envelope(f'<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>'
                    f'<UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>{code}</errorCode><errorDescription>{text}</errorDescription></UPnPError></detail></s:Fault>')

ACTION_LOG = HERE / "upnp_actions.log"

class Upnp(Quiet):
    def send(self, code, body, ctype="text/xml"):
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/rootDesc.xml": self.send(200, DESC.encode())
        elif self.path == "/WANIPCn.xml": self.send(200, SCPD.encode())
        else: self.send(404, b"")
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        action = (self.headers.get("SOAPAction", "").strip('"').split("#") + [""])[1]
        with ACTION_LOG.open("a") as f:
            f.write(action + "\n")
        if action != "GetGenericPortMappingEntry":
            return self.send(500, fault(401, "Invalid Action"))
        import re
        index = int(re.search(r"<NewPortMappingIndex>(\d+)</NewPortMappingIndex>", body).group(1))
        maps = state().get("mappings", [])
        if index >= len(maps):
            return self.send(500, fault(713, "SpecifiedArrayIndexInvalid"))
        m = maps[index]
        inner = ('<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">'
                 f'<NewRemoteHost></NewRemoteHost><NewExternalPort>{m["external"]}</NewExternalPort><NewProtocol>{m["protocol"]}</NewProtocol>'
                 f'<NewInternalPort>{m["internal"]}</NewInternalPort><NewInternalClient>{m["client"]}</NewInternalClient><NewEnabled>1</NewEnabled>'
                 f'<NewPortMappingDescription>{m["description"]}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>'
                 '</u:GetGenericPortMappingEntryResponse>')
        self.send(200, envelope(inner))

class Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def serve_http(port, handler):
    Threaded((IP, port), handler).serve_forever()

def telnet():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((IP, 23)); s.listen(5)
    while True:
        c, _ = s.accept(); c.close()

def ssdp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", 1900))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton("239.255.255.250"), socket.inet_aton(IP)))
    while True:
        data, addr = s.recvfrom(2048)
        text = data.decode(errors="replace")
        if not text.startswith("M-SEARCH"):
            continue
        st = next((l.split(":", 1)[1].strip() for l in text.split("\r\n") if l.lower().startswith("st:")), "ssdp:all")
        reply = (f"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {st}\r\nUSN: uuid:lab-igd::{st}\r\nEXT:\r\n"
                 f"SERVER: Lab/1.0 UPnP/1.0 LabIGD/1.0\r\nLOCATION: http://{IP}:5000/rootDesc.xml\r\n\r\n")
        s.sendto(reply.encode(), addr)

if __name__ == "__main__":
    st = state()
    threads = [threading.Thread(target=serve_http, args=(80, Admin), daemon=True)]
    if st.get("telnet"):
        threads.append(threading.Thread(target=telnet, daemon=True))
    if st.get("upnp"):
        threads += [threading.Thread(target=serve_http, args=(5000, Upnp), daemon=True), threading.Thread(target=ssdp, daemon=True)]
    for t in threads:
        t.start()
    print("router up:", {k: st[k] for k in ("telnet", "upnp")}, flush=True)
    threading.Event().wait()
