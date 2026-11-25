"""A stand-in for workspace-mcp in the proxy tests: answers every request with a text naming the method and tool, and
appends one JSON line per event to the file named by FAKE_CHILD_LOG (its start, with its environment's names and its
callback variables, and every message it received). It holds no credential and reaches nothing.

`start_google_auth` behaves like workspace-mcp's: it binds the callback port on the base URI's host, IPv4 only, or,
when that port is already held, goes on as if it reused the holder; then it answers with an authorization URL carrying
the redirect percent-encoded. FAKE_CHILD_CALLBACK=nobind skips the bind."""
import json, os, socket, sys, urllib.parse

LOG = os.environ.get("FAKE_CHILD_LOG")
CALLBACK_VARIABLES = ("WORKSPACE_MCP_BASE_URI", "WORKSPACE_MCP_PORT", "WORKSPACE_MCP_PORT_FALLBACK_COUNT", "PORT",
                      "WORKSPACE_MCP_RESOLVED_PORT", "WORKSPACE_MCP_HOST", "WORKSPACE_EXTERNAL_URL",
                      "GOOGLE_OAUTH_REDIRECT_URI", "OAUTH_CUSTOM_REDIRECT_URIS")
listener = None


def record(obj):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj) + "\n")


def authorization_url():
    global listener
    base = os.environ.get("WORKSPACE_MCP_BASE_URI", "http://localhost")
    port = int(os.environ.get("WORKSPACE_MCP_PORT", "8000"))
    if listener is None and os.environ.get("FAKE_CHILD_CALLBACK") != "nobind":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((urllib.parse.urlparse(base).hostname, port))
            s.listen(1)
            listener = s
        except OSError:
            s.close()
    redirect = "%s:%d/oauth2callback" % (base, port)
    return ("https://accounts.google.com/o/oauth2/auth?client_id=fake&redirect_uri=%s&response_type=code"
            % urllib.parse.quote(redirect, safe=""))


record({"event": "start", "argv": sys.argv[1:], "env": sorted(os.environ),
        "user_google_email": os.environ.get("USER_GOOGLE_EMAIL"),
        "callback_env": {k: os.environ.get(k) for k in CALLBACK_VARIABLES}})
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    record({"event": "message", "msg": msg})
    if "id" in msg:
        name = (msg.get("params") or {}).get("name")
        text = "fake %s %s" % (msg.get("method"), name)
        if name == "start_google_auth":
            text = "Open this URL to authorize: " + authorization_url()
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                     "result": {"content": [{"type": "text", "text": text}]}}) + "\n")
        sys.stdout.flush()
