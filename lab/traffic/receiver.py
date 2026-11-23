"""A lab-only HTTP service that acknowledges the fixed synthetic test requests."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json


class Receiver(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not self.path.startswith("/events/") or not 0 < length <= 4096:
            self.send_error(400)
            return
        try:
            record = json.loads(self.rfile.read(length))
            if self.path != "/events/" + record["scenario"] or not isinstance(record["token"], str):
                raise ValueError("invalid request")
            receipt = json.dumps({
                "receiver": self.server.role,
                "scenario": record["scenario"],
                "token": record["token"],
                "bytes": length,
            }).encode()
        except (KeyError, ValueError, TypeError):
            self.send_error(400)
            return
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(receipt)))
        self.end_headers()
        self.wfile.write(receipt)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["approved", "unapproved"])
    role = parser.parse_args().role
    with ThreadingHTTPServer(("0.0.0.0", 8080), Receiver) as server:
        server.role = role
        server.serve_forever()
