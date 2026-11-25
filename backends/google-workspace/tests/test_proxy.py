"""Tests of workspace_write_proxy, run as a real process in front of a fake child that holds no credential.

Run from the backend's folder: python -I -B -m unittest discover -s tests
"""
import contextlib, json, os, shutil, socket, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import workspace_write_proxy as proxy

FAKE_CHILD = os.path.join(HERE, "fake_child.py")
TABLE = {"work": {"mode": "domain", "port": "8001", "attachments": "~/.workspace-mcp/attachments-work-test",
                  "tools": ["docs", "drive", "sheets"]}}

# Calls main() in process and reports its return code, whether the OAuth pair reached os.environ, and every
# `taskkill` call the shutdown made (each still executed).
RUNNER = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
import workspace_write_proxy as proxy
spec = json.loads(sys.argv[2])
proxy.LOG_PATH = os.path.join(spec["log_dir"], "proxy.log")
proxy.gate.LOG_PATH = os.path.join(spec["log_dir"], "drift.log")
taskkills, real_run = [], proxy.subprocess.run
def recording_run(cmd, *args, **kwargs):
    if os.path.basename(cmd[0]).lower() == "taskkill.exe":
        env = kwargs.get("env")
        taskkills.append({"cmd": list(cmd), "env": dict(env) if env is not None else None})
    return real_run(cmd, *args, **kwargs)
proxy.subprocess.run = recording_run
rc = proxy.main(spec["argv"], environ=spec["environ"], contexts=spec["contexts"], child=spec["child"],
                rules_file=spec["rules_file"])
sys.stderr.write("RESULT " + json.dumps({"rc": rc, "pair_in_os_environ": any(
    k in os.environ for k in ("GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_CLIENT_SECRET")),
    "taskkill": taskkills, "expected_env": proxy.taskkill_env()}) + "\n")
"""


def free_port():
    """A port free on both loopback families right now, so a test never lands on a listener it did not make."""
    for _ in range(20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
                s6.bind(("::1", port))
        except OSError:
            continue
        return port
    raise RuntimeError("no port free on both loopback families")


@contextlib.contextmanager
def listening(family, host, port):
    """A listener this test process owns: the impostor, as far as the proxy's child is concerned."""
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        s.listen(1)
        yield s
    finally:
        s.close()


class ProxyProcess(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.child_log = os.path.join(self.tmp, "child.jsonl")
        self.missing_rules = os.path.join(self.tmp, "absent", "rules.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def environ(self, **extra):
        env = {"SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"), "PATH": os.environ.get("PATH", ""),
               "GOOGLE_OAUTH_CLIENT_ID": "test-id", "GOOGLE_OAUTH_CLIENT_SECRET": "test-secret",
               "FAKE_CHILD_LOG": self.child_log, "USERPROFILE": self.tmp}
        env.update(extra)
        return env

    def run_proxy(self, frames, contexts=TABLE, child="default", environ=None, argv=("--context", "work")):
        spec = {"argv": list(argv), "environ": environ if environ is not None else self.environ(),
                "contexts": contexts, "child": [sys.executable, "-I", "-B", FAKE_CHILD] if child == "default" else child,
                "rules_file": self.missing_rules, "log_dir": self.tmp}
        run_env = dict(os.environ, USERPROFILE=self.tmp)
        run_env.pop("GOOGLE_OAUTH_CLIENT_ID", None)
        run_env.pop("GOOGLE_OAUTH_CLIENT_SECRET", None)
        p = subprocess.run([sys.executable, "-I", "-B", "-c", RUNNER, BACKEND, json.dumps(spec)],
                           input="".join(json.dumps(f) + "\n" for f in frames), capture_output=True, text=True,
                           timeout=60, env=run_env)
        result = None
        for line in p.stderr.splitlines():
            if line.startswith("RESULT "):
                result = json.loads(line[len("RESULT "):])
        replies = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
        return result, replies

    def child_events(self):
        if not os.path.exists(self.child_log):
            return []
        with open(self.child_log, encoding="utf-8") as f:
            return [json.loads(l) for l in f]

    def test_no_table_starts_nothing(self):
        result, _ = self.run_proxy([], contexts=None)
        self.assertEqual(result["rc"], 2)
        self.assertEqual(self.child_events(), [])

    def test_invalid_table_starts_nothing(self):
        result, _ = self.run_proxy([], contexts={"work": {"mode": "domain"}})
        self.assertEqual(result["rc"], 2)
        self.assertEqual(self.child_events(), [])

    def test_missing_oauth_pair_starts_nothing(self):
        env = self.environ()
        env.pop("GOOGLE_OAUTH_CLIENT_SECRET")
        result, _ = self.run_proxy([], environ=env)
        self.assertEqual(result["rc"], 2)
        self.assertEqual(self.child_events(), [])

    def test_without_rules_writes_refuse_and_reads_forward(self):
        create = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "create_doc", "arguments": {"title": "t"}}}
        read = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "search_drive_files", "arguments": {"query": "q"}}}
        result, replies = self.run_proxy([create, read],
                                         environ=self.environ(USER_GOOGLE_EMAIL="launcher@example.net"))
        self.assertEqual(result["rc"], 0)
        by_id = {r["id"]: r for r in replies}
        self.assertTrue(by_id[1]["result"].get("isError"))
        self.assertIn("rules-unavailable", by_id[1]["result"]["content"][0]["text"])
        self.assertEqual(by_id[1]["result"]["resultType"], "complete")
        self.assertIn("fake tools/call search_drive_files", by_id[2]["result"]["content"][0]["text"])
        names = [e["msg"].get("params", {}).get("name") for e in self.child_events() if e["event"] == "message"]
        self.assertNotIn("create_doc", names)
        start = [e for e in self.child_events() if e["event"] == "start"][0]
        self.assertIsNone(start["user_google_email"])
        self.assertEqual(start["argv"], ["--single-user", "--tools", "docs", "drive", "sheets"])

    def test_unreviewed_tool_and_key_refuse(self):
        unknown = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "delete_everything"}}
        result, replies = self.run_proxy([unknown])
        self.assertIn("tool-not-admitted", replies[0]["result"]["content"][0]["text"])

    def test_the_pair_never_reaches_os_environ(self):
        result, _ = self.run_proxy([])
        self.assertEqual(result["rc"], 0)
        self.assertFalse(result["pair_in_os_environ"])

    def test_shutdown_runs_taskkill_from_system32_with_the_minimal_environment(self):
        result, _ = self.run_proxy([])
        self.assertEqual(result["rc"], 0)
        self.assertEqual(len(result["taskkill"]), 1)
        call = result["taskkill"][0]
        self.assertEqual(call["env"], result["expected_env"])
        program = os.path.join(result["expected_env"]["SystemRoot"], "System32", "taskkill.exe")
        self.assertEqual(os.path.normcase(call["cmd"][0]), os.path.normcase(program))
        self.assertFalse([k for k in call["env"] if "OAUTH" in k.upper()])

    def proxy_log(self):
        path = os.path.join(self.tmp, "proxy.log")
        if not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8") as f:
            return f.read()

    def authorize(self, port, **extra):
        auth = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "start_google_auth",
                                                                             "arguments": {}}}
        table = {"work": dict(TABLE["work"], port=str(port))}
        _, replies = self.run_proxy([auth], contexts=table, environ=self.environ(**extra))
        return replies[0]["result"]

    def test_callback_url_passes_when_the_child_holds_the_port(self):
        result = self.authorize(free_port())
        self.assertFalse(result.get("isError"))
        self.assertIn("accounts.google.com", result["content"][0]["text"])
        self.assertNotIn("CALLBACK-WITHHELD", self.proxy_log())

    def test_foreign_listener_withholds_the_url(self):
        port = free_port()
        with listening(socket.AF_INET, "127.0.0.1", port):
            result = self.authorize(port)
        self.assertTrue(result.get("isError"))
        self.assertIn("callback-port-foreign", result["content"][0]["text"])
        self.assertNotIn("accounts.google.com", json.dumps(result))
        self.assertIn("class=callback-port-foreign", self.proxy_log())

    def test_foreign_listener_on_ipv6_loopback_only_withholds_the_url(self):
        port = free_port()
        with listening(socket.AF_INET6, "::1", port):
            result = self.authorize(port)
        self.assertTrue(result.get("isError"))
        self.assertIn("callback-port-foreign", result["content"][0]["text"])
        self.assertNotIn("accounts.google.com", json.dumps(result))

    def test_callback_url_with_no_listener_is_withheld(self):
        result = self.authorize(free_port(), FAKE_CHILD_CALLBACK="nobind")
        self.assertTrue(result.get("isError"))
        self.assertIn("callback-port-unbound", result["content"][0]["text"])
        self.assertNotIn("accounts.google.com", json.dumps(result))

    def test_child_callback_is_the_loopback_literal_and_nothing_the_launcher_set(self):
        port = free_port()
        self.authorize(port, PORT="9", WORKSPACE_MCP_BASE_URI="http://localhost",
                       GOOGLE_OAUTH_REDIRECT_URI="http://example.net/cb", WORKSPACE_EXTERNAL_URL="http://example.net",
                       OAUTH_CUSTOM_REDIRECT_URIS="http://example.net/cb", WORKSPACE_MCP_PORT_FALLBACK_COUNT="99")
        start = [e for e in self.child_events() if e["event"] == "start"][0]
        self.assertEqual(start["callback_env"], {
            "WORKSPACE_MCP_BASE_URI": "http://127.0.0.1", "WORKSPACE_MCP_PORT": str(port),
            "WORKSPACE_MCP_PORT_FALLBACK_COUNT": str(proxy.CALLBACK_PORT_FALLBACK), "PORT": None,
            "WORKSPACE_MCP_RESOLVED_PORT": None, "WORKSPACE_MCP_HOST": None, "WORKSPACE_EXTERNAL_URL": None,
            "GOOGLE_OAUTH_REDIRECT_URI": None, "OAUTH_CUSTOM_REDIRECT_URIS": None})

    def test_parameter_file_the_user_can_write_refuses(self):
        path = os.path.join(self.tmp, "params.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "contexts": TABLE, "child": [sys.executable]}, f)
        p = subprocess.run([sys.executable, "-I", "-B", os.path.join(BACKEND, "workspace_write_proxy.py"),
                            "--context", "work", "--broker-config", os.path.normpath(path)],
                           input="", capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn("parameter file refused", p.stderr)


class CallbackOrigin(unittest.TestCase):
    def test_encoded_redirect_names_its_port(self):
        url = "https://accounts.google.com/o/oauth2/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A8003%2Foauth2callback"
        self.assertEqual(proxy.callback_ports_named({"content": [{"text": url}]}, 8001), {8003})

    def test_every_loopback_name_counts(self):
        frame = ["localhost:8001", "[::1]:8002", "127.0.0.1:8005"]
        self.assertEqual(proxy.callback_ports_named(frame, 8001), {8001, 8002, 8005})

    def test_ports_outside_the_range_and_other_hosts_do_not(self):
        frame = ["localhost:8000", "127.0.0.1:8006", "example.org:8001", "127.0.0.1:80012"]
        self.assertEqual(proxy.callback_ports_named(frame, 8001), set())

    def test_listeners_are_read_with_their_owner(self):
        port = free_port()
        with listening(socket.AF_INET, "127.0.0.1", port):
            self.assertEqual(proxy.port_listeners(port), [("127.0.0.1", os.getpid())])
            self.assertIsNone(proxy.callback_owner_refusal(port, os.getpid()))
            self.assertEqual(proxy.callback_owner_refusal(port, os.getpid() + 1), "callback-port-foreign")
        self.assertEqual(proxy.callback_owner_refusal(port, os.getpid()), "callback-port-unbound")


class BrokerConfig(unittest.TestCase):
    def read(self, cfg):
        saved = proxy.gate.read_admin_only
        proxy.gate.read_admin_only = lambda path: (json.dumps(cfg).encode("utf-8"), None)
        try:
            return proxy.read_broker_config(r"C:\params.json")
        finally:
            proxy.gate.read_admin_only = saved

    def test_log_dir_is_required(self):
        cfg = {"schema": 1, "contexts": TABLE, "child": [os.path.normpath(sys.executable)]}
        parsed, why = self.read(cfg)
        self.assertIsNone(parsed)
        self.assertIn("log_dir", why)
        parsed, why = self.read(dict(cfg, log_dir=os.path.normpath(tempfile.gettempdir())))
        self.assertIsNone(why)


class TaskkillEnvironment(unittest.TestCase):
    def test_holds_only_the_system_folder(self):
        env = proxy.taskkill_env()
        self.assertEqual(set(env), {"SystemRoot", "PATH"})
        self.assertTrue(env["PATH"].lower().endswith("system32"))


if __name__ == "__main__":
    unittest.main()
