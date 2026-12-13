import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock

seen = []
lock = Lock()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/seen":
            with lock:
                seen.append({"method": "GET", "id": None, "has_id": False, "path": self.path})
            self.send_error(404)
            return
        with lock:
            self.respond(200, json.dumps(seen).encode())

    def do_POST(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0], 16)
                if not size:
                    while self.rfile.readline().strip():
                        pass
                    break
                chunks.append(self.rfile.read(size))
                assert self.rfile.read(2) == b"\r\n"
            body = b"".join(chunks)
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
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
