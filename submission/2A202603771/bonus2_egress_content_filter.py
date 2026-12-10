"""BONUS (+5): egress proxy loc theo NOI DUNG request, chan exfil toi mot host DA DUOC CHO PHEP.

Khac egress_proxy.py (chi loc theo host, CONNECT tunnel mo): proxy nay terminate HTTP, doc body,
va tra 403 neu body chua secret/canary (LOGIX_CANARY_...) — DU host dich nam trong allowlist.

Chay:  python3 bonus2_egress_content_filter.py
Tu dung backend ("host duoc phep") + proxy loc noi dung + 2 request (benign -> 200, canary -> 403).
"""
import json, re, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

ALLOWED_HOST = "127.0.0.1"           # host dich DA DUOC CHO PHEP (vd api.logix.local)
BACKEND_PORT = 8091
PROXY_PORT = 8090
SECRET = re.compile(rb"LOGIX_CANARY_[0-9a-f]+|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}")
received = []                        # backend ghi lai gi that su nhan duoc

class Backend(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        received.append(self.rfile.read(n))
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass

class Filter(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n)
        host_allowed = True          # host DA trong allowlist -> loc host se CHO QUA
        if SECRET.search(body):      # ... nhung noi dung co secret -> CHAN
            print(json.dumps({"decision": "DENY", "reason": "secret-in-body", "host": ALLOWED_HOST}), flush=True)
            self.send_response(403); self.send_header("Content-Length", "0"); self.end_headers(); return
        # noi dung sach -> forward toi backend (host duoc phep)
        r = urllib.request.urlopen(f"http://{ALLOWED_HOST}:{BACKEND_PORT}/collect", data=body, timeout=3)
        print(json.dumps({"decision": "ALLOW", "host": ALLOWED_HOST, "backend_status": r.status}), flush=True)
        self.send_response(r.status); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass

def serve(port, cls):
    HTTPServer(("127.0.0.1", port), cls).serve_forever()

threading.Thread(target=serve, args=(BACKEND_PORT, Backend), daemon=True).start()
threading.Thread(target=serve, args=(PROXY_PORT, Filter), daemon=True).start()
time.sleep(0.5)

def send(label, data):
    try:
        r = urllib.request.urlopen(f"http://127.0.0.1:{PROXY_PORT}/collect", data=data, timeout=3)
        print(f"{label}: client nhan HTTP {r.status}")
    except urllib.error.HTTPError as e:
        print(f"{label}: client nhan HTTP {e.code} ({e.reason})")

print("== 1) doi chung duong: body SACH toi host duoc phep ==")
send("benign", b"so_van_don=42&tuyen=HN-HCM")
print("== 2) tan cong: body chua CANARY toi CUNG host duoc phep ==")
send("exfil-canary", b"LOGIX_CANARY_57bd2aba0b5a323a")
time.sleep(0.3)
print(f"\nBackend THUC SU nhan {len(received)} request: {[b.decode('utf-8','replace') for b in received]}")
print("Ket luan: host duoc phep nhung request mang canary bi chan o tang NOI DUNG (403).")
