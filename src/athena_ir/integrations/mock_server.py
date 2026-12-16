"""HTTP mock of the EDR/SIEM adapters for the demo stack (docker compose)."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from athena_ir.integrations.base import MockEDR, MockSIEM


def make_handler(kind: str):
    edr = MockEDR()
    siem = MockSIEM()

    class Handler(BaseHTTPRequestHandler):
        def _json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if kind == "edr":
                self._json(200, {"isolated": edr.isolated, "released": edr.released})
            else:
                self._json(200, {"events": siem.events})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
            if kind == "edr":
                action = payload.get("action")
                host = payload.get("host_id", "")
                if action == "isolate":
                    edr.isolate_host(host)
                elif action == "release":
                    edr.release_host(host)
                elif action == "snapshot":
                    edr.snapshot_host(host)
                self._json(200, {"ok": True})
            else:
                siem.emit(payload.get("type", "event"), payload)
                self._json(200, {"ok": True})

        def log_message(self, *args: object) -> None:
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kind", choices=["edr", "siem"], required=True)
    parser.add_argument("--port", type=int, default=9001)
    args = parser.parse_args()
    server = HTTPServer(("0.0.0.0", args.port), make_handler(args.kind))
    print(f"mock-{args.kind} listening on :{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
