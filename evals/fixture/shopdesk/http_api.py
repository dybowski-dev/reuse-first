"""Minimal JSON HTTP API for orders (stdlib http.server)."""

import json
import logging
from http.server import BaseHTTPRequestHandler, HTTPServer

from shopdesk.orders import Item, calc_total, create_order
from shopdesk.storage import OrderStore

log = logging.getLogger("shopdesk.http")
STORE = OrderStore()


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/orders":
            orders = STORE.list()
            self._send(200, [{"id": o.id, "total": f"{calc_total(o):,.2f} PLN".replace(",", " ")} for o in orders])
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/orders":
            return self._send(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length))
        items = [Item(**i) for i in payload["items"]]
        order = create_order(payload["id"], payload["email"], items)
        STORE.save(order)
        self._send(201, {"id": order.id})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
