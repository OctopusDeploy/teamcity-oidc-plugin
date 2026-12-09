# Fake Artifactory OIDC token endpoint whose first exchange fails with a 503 and every later one
# succeeds, as a transient outage does. GET /exchanges reports how many exchanges it has served.
import http.server
import json
import threading

TOKEN_PATH = "/access/api/v1/oidc/token"
lock = threading.Lock()
exchanges = 0


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        global exchanges
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != TOKEN_PATH:
            self.reply(404, {})
            return
        with lock:
            exchanges += 1
            first = exchanges == 1
        if first:
            self.reply(503, {"errors": [{"code": "UNAVAILABLE", "message": "transient outage"}]})
        else:
            self.reply(200, {
                "access_token": "flaky-artifactory-token",
                "username": "teamcityprod/teamcity-legacy",
                "expires_in": 14400,
                "token_type": "Bearer",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            })

    def do_GET(self):
        if self.path == "/exchanges":
            with lock:
                self.reply(200, {"exchanges": exchanges})
        else:
            self.reply(404, {})

    def reply(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


http.server.ThreadingHTTPServer(("", 8080), Handler).serve_forever()
