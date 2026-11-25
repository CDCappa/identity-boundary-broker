"""
workspace_write_proxy.py - a stdio MCP proxy in front of workspace-mcp that gates Google Workspace content writes by
destination.

The proxy spawns the workspace-mcp child and forwards newline-delimited JSON-RPC between it and the client. A
`tools/call` for a gated write is evaluated first (`workspace_write_gate.evaluate()` over `get_drive_file_permissions`,
fetched through the same child) and refused when the destination is outside the configured accounts or public. Reads
and allowed writes are forwarded. Any other tool name, and any gated call with an argument key outside its admitted
set, is refused. Any failure while evaluating a write refuses it.

Credentials: GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET from the environment the caller hands in, passed
to the child only.

The child's output is never republished: stderr is drained and matched only for the auth-condition markers, and a
stdout line that is not a JSON-RPC frame is dropped. Everything the proxy emits on its own is a constant of this file.

The authorization callback: the proxy sets the child's callback base (`http://127.0.0.1`), port and fallback range,
and drops every launching-environment variable that would change them. Before forwarding any frame that names a
loopback origin in the context's callback range, it requires every TCP listener on that port, IPv4 and IPv6, to belong
to the child's process; otherwise the frame is withheld and the client gets a constant error.

The accounts come from the admin-only rules file the gate loads. Without it every gated write is refused, while reads
and auth keep forwarding.

The context table is not in code either, and without one the proxy does not start. Two ways to run it:
  - as a program: `python -I -m workspace_write_proxy --context <name> --broker-config <path>`. The parameter file must
    pass the same admin-only check as the rules file. Keys (closed contract): `schema` (1), `contexts` (the table, see
    `workspace_write_gate.parse_contexts`), `child` (the child's command before its arguments, first element an
    existing absolute file), `log_dir` (an existing folder for both logs), and optionally `rules_file` (overrides the
    default path).
  - in process: `main(argv, environ=..., contexts=..., child=...)`. `environ` is the environment the child is built
    from; the proxy never writes it back to `os.environ`.
"""
import sys, os, json, threading, queue, subprocess, time, secrets, re, socket, struct, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import workspace_write_gate as gate

GATED = set(gate.MODIFY_TOOLS) | set(gate.CREATE_TOOLS)
# Forwarded without evaluation; every other `tools/call` name is refused.
FORWARDED = gate.READ_TOOLS | gate.AUTH_TOOLS
NOT_ADMITTED = ("tool-not-admitted", "argument-not-admitted")
LOG_PATH = os.path.join(HERE, "workspace_write_proxy.log")

# Upper bound on any `tools/call`; when it passes, the client gets a timeout error instead of no answer.
TOOL_CALL_TIMEOUT_S = float(os.environ.get("GW_PROXY_TOOL_CALL_TIMEOUT_S", "180"))

# The child's own markers for an expired or revoked credential, matched on its stderr. They only add a re-auth clause
# to the timeout message.
AUTH_MARKERS = ("invalid_grant", "expired or revoked")

# Per-process nonce in the ids of the proxy's own child calls (`__gate_<nonce>_<n>`), so a client id cannot match one.
NONCE = secrets.token_hex(8)

# The child's arguments, from the context's row of the table.
def child_args(ctx):
    return ["--single-user", "--tools"] + list(ctx["tools"])

# Exit code of the proxy when its child exits without being asked to.
PROXY_CHILD_DIED_EXIT = 3

# Launching-environment variables that would change the child's callback port or redirect; dropped from its copy.
CALLBACK_ENV_DROPPED = ("PORT", "WORKSPACE_MCP_RESOLVED_PORT", "WORKSPACE_MCP_HOST", "WORKSPACE_EXTERNAL_URL",
                        "GOOGLE_OAUTH_REDIRECT_URI", "OAUTH_CUSTOM_REDIRECT_URIS")
# The loopback IP literal rather than `localhost`, so the browser resolves no name.
CALLBACK_BASE_URI = "http://127.0.0.1"
# How many ports after the context's own the child may fall back to when its port is held at start.
CALLBACK_PORT_FALLBACK = 4
# A loopback origin under any of its names.
LOOPBACK_ORIGIN = re.compile(r"(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]):(\d{1,5})(?!\d)", re.IGNORECASE)
CALLBACK_REFUSED = ("BLOCKED: the authorization callback port is not held by this context's Google server alone, so the "
                    "URL was withheld (deterministic until the port is freed): %s")


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def callback_ports_named(msg, first_port):
    """The ports of the callback range [first_port, first_port + CALLBACK_PORT_FALLBACK] that any string in `msg` names
    on a loopback host, read raw and after each round of percent-decoding."""
    ports = set()
    for s in _strings(msg):
        for _ in range(4):
            for m in LOOPBACK_ORIGIN.finditer(s):
                p = int(m.group(1))
                if first_port <= p <= first_port + CALLBACK_PORT_FALLBACK:
                    ports.add(p)
            decoded = urllib.parse.unquote(s)
            if decoded == s:
                break
            s = decoded
    return ports


def port_listeners(port):
    """[(address, pid)] for every TCP listener on `port`, IPv4 and IPv6, any local address; None when the system table
    cannot be read, or not on Windows. Reads iphlpapi `GetExtendedTcpTable` (TCP_TABLE_OWNER_PID_LISTENER)."""
    if os.name != "nt":
        return None
    import ctypes
    try:
        get_table = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    except Exception:
        return None
    found = []
    # (family, row size, offset of the local address and its length, offset of the local port, offset of the pid)
    for family, row_size, addr_at, addr_len, port_at, pid_at in ((socket.AF_INET, 24, 4, 4, 8, 20),
                                                                 (socket.AF_INET6, 56, 0, 16, 20, 52)):
        size = ctypes.c_ulong(0)
        for _ in range(8):  # the table can grow between the size query and the read
            buf = ctypes.create_string_buffer(max(size.value, 4))
            rc = get_table(buf, ctypes.byref(size), False, family, 3, 0)
            if rc == 0:
                break
            if rc != 122:  # anything but ERROR_INSUFFICIENT_BUFFER
                return None
        else:
            return None
        raw = buf.raw
        count = struct.unpack_from("<I", raw, 0)[0]
        if 4 + count * row_size > len(raw):
            return None
        for i in range(count):
            row = 4 + i * row_size
            if (raw[row + port_at] << 8 | raw[row + port_at + 1]) == port:
                address = socket.inet_ntop(family, raw[row + addr_at:row + addr_at + addr_len])
                found.append((address, struct.unpack_from("<I", raw, row + pid_at)[0]))
    return found


def callback_owner_refusal(port, child_pid):
    """None when every listener on `port` belongs to `child_pid`; otherwise the class of the refusal. No listener at all
    also refuses."""
    listeners = port_listeners(port)
    if listeners is None:
        return "callback-port-unreadable"
    if not listeners:
        return "callback-port-unbound"
    if any(pid != child_pid for _, pid in listeners):
        return "callback-port-foreign"
    return None


# How often a context with `attachment_retention_s` sweeps its file store.
ATTACHMENT_SWEEP_EVERY_S = 30.0


def sweep_attachments(directory, max_age_s, now=None):
    """Remove every regular file in `directory` whose mtime is older than `max_age_s`, and return how many went.
    Subfolders are left alone, and a file that cannot be removed is skipped."""
    cutoff = (time.time() if now is None else now) - max_age_s
    removed = 0
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return 0
    for entry in entries:
        try:
            if entry.is_file(follow_symlinks=False) and entry.stat(follow_symlinks=False).st_mtime < cutoff:
                os.unlink(entry.path)
                removed += 1
        except OSError:
            continue
    return removed


def start_attachment_sweeper(ctx_name, ctx, stop_event):
    """For a context with `attachment_retention_s`: sweep now, then every ATTACHMENT_SWEEP_EVERY_S until stopped.
    Returns the thread, or None for a context without the field."""
    max_age = ctx.get("attachment_retention_s")
    if not max_age:
        return None
    directory = os.path.expanduser(ctx["attachments"])

    def loop():
        while True:
            n = sweep_attachments(directory, max_age)
            if n:
                log("attachment-sweep context=%s removed=%d older-than=%ss" % (ctx_name, n, max_age))
            if stop_event.wait(ATTACHMENT_SWEEP_EVERY_S):
                return

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


def log(msg):
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), msg))
    except Exception:
        pass


def classify(reason):
    """Map a gate reason to the coarse class shown to the client; the full reason stays in the log."""
    r = (reason or "").lower()
    if "rules file unavailable" in r:
        return "rules-unavailable"
    if "tool not admitted" in r:
        return "tool-not-admitted"
    if "argument not admitted" in r:
        return "argument-not-admitted"
    if "external sink" in r:
        return "external-to-context"
    if "publicly shared" in r or "unbounded sink" in r:
        return "publicly-shared"
    if "shared drive" in r:
        return "shared-drive-unresolved"
    return "unverifiable-destination"  # any other reason the destination could not be evaluated


def taskkill_env():
    """The whole environment `taskkill` gets: the system folder and nothing else."""
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return {"SystemRoot": root, "PATH": os.path.join(root, "System32")}


BROKER_FLAG = "--broker-config"
BROKER_KEYS = frozenset(["schema", "contexts", "child", "log_dir", "rules_file"])


def read_broker_config(path):
    """(config, None) or (None, reason). The file must pass the gate's admin-only check, then a closed contract: an
    unknown key or a value of the wrong shape refuses it whole."""
    raw, why = gate.read_admin_only(path)
    if raw is None:
        return None, why
    try:
        cfg = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, "%s: not UTF-8 JSON" % path
    if not isinstance(cfg, dict) or cfg.get("schema") != 1 or set(cfg) - BROKER_KEYS:
        return None, "%s: must hold `schema` 1 and only the keys %s" % (path, sorted(BROKER_KEYS))
    absolute = lambda p: isinstance(p, str) and os.path.isabs(p) and os.path.normpath(p) == p
    if not (absolute(cfg.get("log_dir")) and os.path.isdir(cfg["log_dir"])):
        return None, "%s: `log_dir` is missing or not an existing absolute folder" % path
    if "contexts" not in cfg:
        return None, "%s: holds no `contexts` table" % path
    child = cfg.get("child")
    if not (isinstance(child, list) and child and all(isinstance(a, str) and a for a in child)
            and absolute(child[0]) and os.path.isfile(child[0])):
        return None, "%s: `child` is not a command whose first element is an existing absolute file" % path
    if "rules_file" in cfg and not absolute(cfg["rules_file"]):
        return None, "%s: `rules_file` is not an absolute path" % path
    return cfg, None


def _arg(argv, flag):
    if flag in argv:
        i = argv.index(flag)
        return argv[i + 1] if i + 1 < len(argv) else None
    return None


def main(argv=None, environ=None, contexts=None, child=None, rules_file=None):
    global LOG_PATH  # moved by a parameter file's `log_dir`
    argv = list(sys.argv[1:] if argv is None else argv)
    ctx_name = _arg(argv, "--context")

    # The table and the child come either from the in-process caller or from the parameter file, never both.
    if BROKER_FLAG in argv:
        if contexts is not None or child is not None:
            sys.stderr.write("workspace_write_proxy: a parameter file and in-process parameters are exclusive\n")
            return 2
        broker, why = read_broker_config(_arg(argv, BROKER_FLAG))
        if broker is None:
            sys.stderr.write("workspace_write_proxy: parameter file refused: %s\n" % (why,))
            return 2
        LOG_PATH = os.path.join(broker["log_dir"], "workspace_write_proxy.log")
        gate.LOG_PATH = os.path.join(broker["log_dir"], "workspace_write_gate.drift.log")
        contexts, child, rules_file = broker["contexts"], list(broker["child"]), broker.get("rules_file")
    if contexts is None or not child:
        sys.stderr.write("workspace_write_proxy: no context table or no child command; nothing is started\n")
        return 2
    why = gate.configure(contexts, rules_file)
    if why:
        log("FATAL context table refused: %s - child NOT spawned" % (why,))
        sys.stderr.write("workspace_write_proxy: context table refused: %s\n" % (why,))
        return 2
    ctx = gate.CONTEXTS.get(ctx_name or "")
    if ctx is None:
        sys.stderr.write("workspace_write_proxy: unknown/missing --context (got %r)\n" % (ctx_name,))
        return 2

    # MCP stdio is UTF-8; the console default on Windows is not.
    try:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    if ctx["email"]:
        log("start context=%s email=%s" % (ctx_name, ctx["email"]))
    else:
        log("start context=%s WRITES REFUSED: %s" % (ctx_name, gate.rules_missing(ctx)))

    # The child's environment is a copy of the one handed in.
    env = dict(os.environ if environ is None else environ)
    if not (env.get("GOOGLE_OAUTH_CLIENT_ID") and env.get("GOOGLE_OAUTH_CLIENT_SECRET")):
        log("FATAL GOOGLE_OAUTH_CLIENT_ID/SECRET not both in the environment context=%s - child NOT spawned"
            % (ctx_name,))
        sys.stderr.write("workspace_write_proxy: the OAuth pair is not in the environment\n")
        return 2
    # The account comes only from the rules file.
    env.pop("USER_GOOGLE_EMAIL", None)
    if ctx["email"]:
        env["USER_GOOGLE_EMAIL"]       = ctx["email"]
    env["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
    # The callback's base, port and fallback range are set here, never by the launching environment.
    for name in CALLBACK_ENV_DROPPED:
        env.pop(name, None)
    env["WORKSPACE_MCP_BASE_URI"]      = CALLBACK_BASE_URI
    env["WORKSPACE_MCP_PORT"]          = ctx["port"]
    env["WORKSPACE_MCP_PORT_FALLBACK_COUNT"] = str(CALLBACK_PORT_FALLBACK)
    # The context's own file store: downloads land in it, and it is the only folder the child uploads from.
    env["WORKSPACE_ATTACHMENT_DIR"]    = os.path.expanduser(ctx["attachments"])
    env.pop("ALLOWED_FILE_DIRS", None)
    # With a retention, downloads are removed by age while the proxy runs and once more when it stops.
    sweep_stop = threading.Event()
    start_attachment_sweeper(ctx_name, ctx, sweep_stop)
    child_cmd = list(child)
    if not os.path.isfile(child_cmd[0]):
        sys.stderr.write("workspace_write_proxy: the child's program does not exist (%s)\n" % child_cmd[0])
        log("FATAL child program missing at %s - child NOT spawned" % child_cmd[0])
        return 2
    try:
        proc = subprocess.Popen(
            child_cmd + child_args(ctx),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
    except Exception as e:
        sys.stderr.write("workspace_write_proxy: cannot spawn child: %r\n" % (e,))
        return 2

    cc_out_lock   = threading.Lock()
    child_in_lock = threading.Lock()
    internal      = {}                 # private id -> Queue: the proxy's own child calls, never forwarded
    internal_lock = threading.Lock()
    counter       = [0]
    auth_flag     = {"hit": False}     # set by pump_err when an auth marker appears on stderr
    pending       = {}                 # client tools/call id -> monotonic deadline
    answered      = set()              # client ids this proxy already answered with a timeout
    pending_lock  = threading.Lock()

    def to_cc(obj):
        with cc_out_lock:
            sys.stdout.write(json.dumps(obj) + "\n"); sys.stdout.flush()

    def tool_error_to_cc(reqid, msg):
        # The one place this proxy authors a tool result. `resultType` is required by newer protocol revisions and
        # ignored by older ones.
        to_cc({"jsonrpc": "2.0", "id": reqid,
               "result": {"resultType": "complete",
                          "content": [{"type": "text", "text": msg}], "isError": True}})

    def to_cc_raw(raw):
        with cc_out_lock:
            sys.stdout.write(raw + "\n"); sys.stdout.flush()

    def to_child_raw(raw):
        with child_in_lock:
            proc.stdin.write(raw + "\n"); proc.stdin.flush()

    def to_child_obj(obj):
        with child_in_lock:
            proc.stdin.write(json.dumps(obj) + "\n"); proc.stdin.flush()

    # Stderr pump: drains every line (an unread pipe would block the child) and forwards none.
    def pump_err():
        try:
            for line in proc.stderr:
                try:
                    if not auth_flag["hit"] and any(mk in line.lower() for mk in AUTH_MARKERS):
                        auth_flag["hit"] = True
                        log("auth-condition context=%s" % (ctx_name,))   # the class, never the line
                except Exception:
                    pass          # never stop draining
        except Exception as e:
            log("pump_err ended: %r" % (e,))
    threading.Thread(target=pump_err, daemon=True).start()

    def claim_response(reqid):
        """True if the caller may answer reqid; False if the watchdog already timed it out. The child's response, a
        refusal and the watchdog all claim through here, so each id is answered exactly once."""
        if reqid is None:
            return True
        with pending_lock:
            already = reqid in answered
            pending.pop(reqid, None)
            if already:
                answered.discard(reqid)
            return not already

    def timeout_reply(reqid):
        # The re-auth clause depends on `auth_flag` alone.
        msg = "No response from the Google server in %gs." % (TOOL_CALL_TIMEOUT_S,)
        if auth_flag["hit"]:
            msg += (" The server reported an authentication condition for this context: re-auth is pending and the "
                    "account owner must complete the browser flow.")
        log("TIMEOUT id=%s context=%s auth_condition=%s" % (reqid, ctx_name, auth_flag["hit"]))
        tool_error_to_cc(reqid, msg)

    def watchdog():
        # 1s tick, which is also the floor on the timeout.
        while True:
            time.sleep(1.0)
            now = time.monotonic()
            expired = []
            with pending_lock:
                for rid, deadline in list(pending.items()):
                    if deadline <= now:
                        pending.pop(rid, None)
                        answered.add(rid)     # a late response for it is dropped
                        expired.append(rid)
            for rid in expired:
                try:
                    timeout_reply(rid)
                except Exception as e:
                    log("watchdog reply failed id=%s: %r" % (rid, e))
    threading.Thread(target=watchdog, daemon=True).start()

    first_callback_port = int(ctx["port"])

    def withhold_callback_frame(m, mid, cls, port):
        # A response gets a constant error (a tool result for a tools/call, a JSON-RPC error otherwise); a notification
        # or a request from the child is dropped.
        log("CALLBACK-WITHHELD id=%s context=%s port=%s class=%s" % (mid, ctx_name, port, cls))
        if mid is None or not ("result" in m or "error" in m):
            return
        with pending_lock:
            is_tool_call = mid in pending
        if not claim_response(mid):
            return
        if is_tool_call:
            tool_error_to_cc(mid, CALLBACK_REFUSED % cls)
        else:
            to_cc({"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": CALLBACK_REFUSED % cls}})

    # Downstream pump: child -> client, except responses to the proxy's own calls (routed to their queue).
    OURS = "__gate_" + NONCE
    def pump_down():
        try:
            for line in proc.stdout:
                line = line.rstrip("\r\n")
                if not line:
                    continue
                mid = None
                try:
                    m = json.loads(line); mid = m.get("id")
                except Exception:
                    # Not a protocol frame: dropped, and only its size is logged.
                    log("non-protocol-stdout-drop context=%s chars=%d" % (ctx_name, len(line)))
                    continue
                # Any id with this process's nonce answers one of the proxy's own calls: routed to its waiter, or
                # dropped if the waiter timed out. Never forwarded.
                if isinstance(mid, str) and mid.startswith(OURS):
                    with internal_lock:
                        q = internal.get(mid)
                    if q is not None:
                        q.put(m)
                    else:
                        log("orphan-drop id=%s (late internal response after timeout) -> dropped, not forwarded" % mid)
                    continue
                refused = None
                for port in sorted(callback_ports_named(m, first_callback_port)):
                    cls = callback_owner_refusal(port, proc.pid)
                    if cls:
                        refused = (cls, port)
                        break
                if refused:
                    withhold_callback_frame(m, mid, refused[0], refused[1])
                    continue
                if not claim_response(mid):
                    # already answered by the watchdog
                    log("late-response-drop id=%s (already answered by timeout)" % (mid,))
                    continue
                to_cc_raw(line)       # forwarded unchanged
        except Exception as e:
            log("pump_down ended: %r" % (e,))
    down = threading.Thread(target=pump_down, daemon=True)
    down.start()

    # Set when the proxy itself shuts the child down, so the reaper can tell that exit from a death.
    stopping = threading.Event()

    def reaper():
        rc = proc.wait()
        if stopping.is_set():
            return
        # What the child wrote before exiting still reaches the client.
        down.join(timeout=5)
        log("FATAL child exited rc=%s context=%s - proxy exiting" % (rc, ctx_name))
        # Under the client-output lock, so the exit never cuts a frame.
        with cc_out_lock:
            try:
                sys.stderr.write("workspace_write_proxy: child exited (exit %s); the Google server is gone, so this "
                                 "proxy exits instead of leaving its client waiting\n" % (rc,))
                sys.stderr.flush()
            except Exception:
                pass
            # os._exit: the main thread is blocked reading stdin.
            os._exit(PROXY_CHILD_DIED_EXIT)
    threading.Thread(target=reaper, daemon=True).start()

    def call_child(method, params, timeout):
        # Sent straight to the child, bypassing the gate; the response is routed back by its nonce id.
        with internal_lock:
            counter[0] += 1
            rid = "__gate_%s_%d" % (NONCE, counter[0])
            q = queue.Queue(); internal[rid] = q
        to_child_obj({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            return None
        finally:
            with internal_lock:
                internal.pop(rid, None)

    def fetch_meta(ids, envelope):
        """({file_id: text}, None) or (None, reason). `envelope` holds the protocol keys of the triggering request's
        `_meta` (see envelope_of), so the proxy's request matches the connection's protocol revision."""
        out = {}
        for fid in ids:
            params = {"name": "get_drive_file_permissions",
                      "arguments": {"file_id": fid, "user_google_email": ctx["email"]}}
            if envelope:
                params["_meta"] = dict(envelope)
            resp = call_child("tools/call", params, gate.FETCH_TIMEOUT_S)
            if resp is None:
                return None, "could not fetch destination metadata (spawn/timeout) -> fail-closed"
            if "error" in resp:
                # A protocol error is reported apart from empty metadata.
                return None, ("metadata request refused by the server (JSON-RPC %s) -> fail-closed"
                              % ((resp.get("error") or {}).get("code"),))
            txt = "".join(c.get("text", "") for c in resp.get("result", {}).get("content", []))
            out[fid] = txt
        return out, None

    def envelope_of(m):
        # Only the spec-reserved protocol keys; a client progress token must not travel onto the proxy's request.
        meta = ((m.get("params") or {}).get("_meta")) or {}
        if not isinstance(meta, dict):
            return {}
        return {k: v for k, v in meta.items() if k.startswith("io.modelcontextprotocol/")}

    def block(reqid, reason):
        # A refusal is a tool result with isError and the reason's class only; the full reason stays in the log.
        cls = classify(reason)
        if not claim_response(reqid):
            log("BLOCK id=%s suppressed - already answered by timeout (class=%s)" % (reqid, cls))
            return
        log("BLOCK id=%s class=%s reason=%s" % (reqid, cls, reason))
        msg = ("BLOCKED by Drive write-destination gate "
               "(deterministic - retrying will not change this): %s" % cls)
        if cls in NOT_ADMITTED:
            msg += (". This gate admits only the tools and arguments reviewed into its pinned lists; nothing is "
                    "admitted at run time.")
        elif cls == "rules-unavailable":
            # The rules file's local error, so an administrator can repair it.
            msg += ". Every write is refused until the admin-only rules file loads: %s." % (gate.RULES_ERROR,)
        tool_error_to_cc(reqid, msg)

    def resolve_targets(tool, args):
        """(targets, immediate) - immediate is ('allow',None) | ('deny',reason) | None."""
        if tool in gate.MODIFY_TOOLS:
            tid = args.get(gate.MODIFY_TOOLS[tool])
            if not tid:
                return None, ("deny", "write to %s with no target id -> fail-closed" % tool)
            targets = [tid]
            if tool == "update_drive_file" and args.get("add_parents"):
                targets += [x.strip() for x in str(args["add_parents"]).split(",") if x.strip()]
            return targets, None
        dest = gate.CREATE_TOOLS[tool]
        folder = args.get(dest) if dest is not None else None
        if folder in gate.OWN_ROOTS:
            return [], ("allow", None)
        return [folder], None

    def handle_gated(raw, m):
        # Runs in a worker thread so the metadata fetch does not block the upstream pump. Any error refuses.
        reqid = m.get("id")
        params = m.get("params", {}) or {}
        name = params.get("name", "")
        args = params.get("arguments")
        try:
            # Without the rules file's values no write runs, own-root creates included.
            missing = gate.rules_missing(ctx)
            if missing:
                block(reqid, missing)
                return
            # Only admitted keys, compared exactly.
            if args is None:
                args = {}
            if not isinstance(args, dict):
                block(reqid, "argument not admitted: arguments is %s, not an object" % type(args).__name__)
                return
            extra = sorted(set(args) - gate.ADMITTED_KEYS[name])
            if extra:
                block(reqid, "argument not admitted for %s: %s" % (name, extra))
                return
            targets, imm = resolve_targets(name, args)
            if imm is not None:
                kind, reason = imm
                if kind == "allow":
                    log("ALLOW (own-root) id=%s tool=%s" % (reqid, name)); to_child_raw(raw)
                else:
                    block(reqid, reason)
                return
            meta, why = fetch_meta(targets, envelope_of(m))
            if meta is None:
                block(reqid, why); return
            blocked = None
            for tid in targets:
                ok, reason = gate.evaluate(ctx, meta.get(tid, ""))
                if not ok:
                    blocked = reason; break
            if blocked:
                block(reqid, blocked)
            else:
                log("ALLOW (evaluated) id=%s tool=%s targets=%s" % (reqid, name, targets)); to_child_raw(raw)
        except Exception as e:
            block(reqid, "gate internal error (%r) -> fail-closed" % (e,))

    # Upstream pump (main thread): client -> child. A gated tools/call is handed to a worker thread.
    try:
        for line in sys.stdin:
            raw = line.rstrip("\r\n")
            if not raw:
                continue
            try:
                m = json.loads(raw)
            except Exception:
                to_child_raw(raw); continue

            if m.get("method") == "tools/call":
                # Every tool call gets a deadline, gated or not.
                rid = m.get("id")
                if rid is not None:
                    with pending_lock:
                        pending[rid] = time.monotonic() + TOOL_CALL_TIMEOUT_S
                params = m.get("params")
                name = params.get("name") if isinstance(params, dict) else None
                if rid is None:
                    # A call with no id cannot be answered: dropped, never forwarded.
                    log("DROP tools/call with no id (name %r)" % (name,))
                    continue
                if not isinstance(name, str):
                    # A non-string name is refused before any lookup.
                    block(rid, "tool not admitted: name is %s" % type(name).__name__)
                    continue
                if name in GATED:
                    threading.Thread(target=handle_gated, args=(raw, m), daemon=True).start()
                    continue
                if name not in FORWARDED:
                    # A name on no list is refused.
                    block(rid, "tool not admitted: %r" % (name,))
                    continue

            to_child_raw(raw)  # forwarded unchanged
    except Exception as e:
        log("pump_up ended: %r" % (e,))
    finally:
        stopping.set()
        try:
            try: proc.stdin.close()
            except Exception: pass
            root = taskkill_env()["SystemRoot"]
            subprocess.run([os.path.join(root, "System32", "taskkill.exe"), "/F", "/T", "/PID", str(proc.pid)],
                           env=taskkill_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except Exception:
            try: proc.kill()
            except Exception: pass
        sweep_stop.set()
        if ctx.get("attachment_retention_s"):
            n = sweep_attachments(os.path.expanduser(ctx["attachments"]), ctx["attachment_retention_s"])
            if n:
                log("attachment-sweep context=%s removed=%d at stop" % (ctx_name, n))
        log("stop context=%s" % (ctx_name,))
    return 0


if __name__ == "__main__":
    sys.exit(main())
