# Azurite-class blob shim for the P4-F live gate.
# Emulates just enough of the Azure Blob REST surface for the agent's
# azure_blob transport, and bridges every PUT to the mock Mythic TLV
# machinery so the agent gets real tasking over the blob channel.
#
#   PUT  /{container}/ats/{name}.blob   -> treat body as an agent message
#                                          (base64(uuid + encrypted TLV)),
#                                          run through MockMythicState,
#                                          store response at sta/{name}.blob
#   GET  /{container}/sta/{name}.blob   -> return the stored response (or 404)
#   DELETE /{container}/sta/{name}.blob -> 202, drop it
#
# Run: python blob_shim.py --port 8090
import base64
import json
import sys
import os
import importlib.util
from http.server import HTTPServer, BaseHTTPRequestHandler

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "mms", os.path.join(HERE, "..", "mock_mythic_server.py"))
mms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mms)

STATE = None  # MockMythicState
STORE = {}    # name -> response bytes


class Handler(BaseHTTPRequestHandler):
    def _container_path(self):
        # path like /{container}/ats/{name}.blob
        parts = self.path.strip("/").split("/")
        if len(parts) != 3:
            return None, None
        return parts[1], parts[2]

    def do_PUT(self):
        cp = self._container_path()
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        if not cp or cp[0] != "ats":
            self.send_response(400); self.end_headers(); return
        name = cp[1]
        resp = STATE.process_message(body)
        STORE[name] = resp
        self.send_response(201)
        self.send_header("x-ms-request-id", "shim")
        self.end_headers()

    def do_GET(self):
        if self.path == "/dump":
            with STATE.lock:
                lines = list(STATE.exchange_log)
            body = "\n".join(lines).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/queue/"):
            cmd = self.path.split("/queue/")[1].split("?")[0]
            params_str = self.path.split("?params=")[1].split("&")[0] if "?params=" in self.path else "{}"
            from urllib.parse import unquote_plus
            try:
                params = json.loads(unquote_plus(params_str))
            except Exception:
                params = {}
            tid = STATE.queue_task(cmd, params)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"task_id": tid}).encode())
            return
        cp = self._container_path()
        if not cp or cp[0] != "sta":
            self.send_response(400); self.end_headers(); return
        data = STORE.get(cp[1])
        if data is None:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self):
        cp = self._container_path()
        if cp and cp[1] in STORE:
            del STORE[cp[1]]
        self.send_response(202); self.end_headers()

    def log_message(self, fmt, *args):
        try:
            with open(r"D:\CyberSecurity\SharedDisk\MALDEV\Mythic Development\Agents\EmeraldStrike\Payload_Type\emeraldstrike\emeraldstrike\tests\gate\blob_shim.log", "a") as f:
                f.write(self.command + " " + self.path + "\n")
        except Exception:
            pass


if __name__ == "__main__":
    port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else 8090
    STATE = mms.MockMythicState("22222222-2222-2222-2222-222222222222",
                                bytes.fromhex("4142434445464748494a4b4c4d4e4f505152535455565758595a616263646566"))
    srv = HTTPServer(("127.0.0.1", port), Handler)
    if "--tls" in sys.argv:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(HERE, "shim_cert.pem"),
                            os.path.join(HERE, "shim_key.pem"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        print(f"blob shim on :{port} TLS (container 'test')", flush=True)
    else:
        print(f"blob shim on :{port} (container 'test')", flush=True)
    srv.serve_forever()
