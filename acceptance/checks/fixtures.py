"""Isolated AssetExplorer read fixture; synthetic credentials stay in memory."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class ReadOnlyFixture(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/v3/assets") is False:
            self.send_error(404)
            return
        if self.headers.get("technician_key") != os.environ["AE_API_KEY"]:
            self.send_error(403)
            return
        query = parse_qs(urlsplit(self.path).query)
        payload = json.loads(query["input_data"][0])
        assert payload["list_info"] == {"row_count": 1, "start_index": 1}
        body = json.dumps({"assets": [], "list_info": {"has_more_rows": False}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.send_error(405)

    def log_message(self, *args):
        # URLs contain no generated credentials; avoid retaining request detail.
        return


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8088), ReadOnlyFixture)
    server.serve_forever()
