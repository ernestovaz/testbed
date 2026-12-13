import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock

seen = []
arrivals = []
lock = Lock()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/seen", "/arrivals"):
            with lock:
                seen.append({"method": "GET", "id": None, "has_id": False, "path": self.path})
            self.send_error(404)
            return
        with lock:
            self.respond(200, json.dumps(seen if self.path == "/seen" else arrivals).encode())

    def do_POST(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0], 16)
                if not size:
                    while True:
                        trailer = self.rfile.readline()
                        if not trailer:
                            self.close_connection = True
                            return
                        if trailer == b"\r\n":
                            break
                    break
                chunk = self.rfile.read(size)
                if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                    self.close_connection = True
                    return
                chunks.append(chunk)
            body = b"".join(chunks)
        else:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            if len(body) != length:
                self.close_connection = True
                return
        with lock:
            arrivals.append({"sha256": hashlib.sha256(body).hexdigest(), "size": len(body)})
        request = json.loads(body)
        with lock:
            seen.append({"method": request["method"], "id": request.get("id"), "has_id": "id" in request})
        if "id" not in request:
            self.respond(204, b"")
        else:
            self.respond(200, json.dumps({
                "jsonrpc": "2.0", "id": request["id"], "result": "ok"
            }).encode())

    def respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8545), Handler).serve_forever()
