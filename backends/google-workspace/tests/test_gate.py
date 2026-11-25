"""Tests of workspace_write_gate: the context table, the rules file's contract and reader, and the decision.

Run from the backend's folder: python -I -B -m unittest discover -s tests
"""
import copy, os, shutil, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import workspace_write_gate as gate

TABLE = {
    "work":     {"mode": "domain", "port": "8001", "attachments": "~/.workspace-mcp/attachments-work",
                 "attachment_retention_s": 600, "tools": ["docs", "drive", "sheets", "forms"]},
    "personal": {"mode": "exact", "port": "8002", "attachments": "~/.workspace-mcp/attachments-personal",
                 "tools": ["docs", "drive", "sheets"]},
}
VALUES = {"work": {"email": "someone@example.org", "domain": "example.org"},
          "personal": {"email": "someone@example.com", "domain": None}}
USER = "S-1-5-21-1-2-3-1001"
NOT_PUBLIC = "Sharing Status\nNOT shared with 'Anyone with the link'"
PUBLIC = "Sharing Status\nshared with 'Anyone with the link'"


def meta(owner, sharing=NOT_PUBLIC):
    return "File: x\nOwners: Owner (%s)\n%s" % (owner, sharing)


def rules_bytes(contexts):
    import json
    return json.dumps({"schema": 1, "contexts": contexts}).encode("utf-8")


class ContextTable(unittest.TestCase):
    def test_valid_table_parses(self):
        table, why = gate.parse_contexts(copy.deepcopy(TABLE))
        self.assertIsNone(why)
        self.assertEqual(table["work"]["tools"], ("docs", "drive", "sheets", "forms"))
        self.assertIsNone(table["work"]["email"])

    def refused(self, mutate):
        t = copy.deepcopy(TABLE)
        mutate(t)
        table, why = gate.parse_contexts(t)
        self.assertIsNone(table)
        self.assertTrue(why)
        return why

    def test_unknown_key_refuses(self):
        self.refused(lambda t: t["work"].update(extra=1))

    def test_missing_key_refuses(self):
        self.refused(lambda t: t["work"].pop("port"))

    def test_mode_outside_the_two_refuses(self):
        self.refused(lambda t: t["work"].update(mode="any"))

    def test_port_not_a_string_number_refuses(self):
        self.refused(lambda t: t["work"].update(port=8001))

    def test_shared_download_folder_refuses(self):
        self.refused(lambda t: t["personal"].update(attachments=t["work"]["attachments"]))

    def test_empty_families_refuse(self):
        self.refused(lambda t: t["work"].update(tools=[]))

    def test_boolean_retention_refuses(self):
        self.refused(lambda t: t["work"].update(attachment_retention_s=True))

    def test_empty_table_refuses(self):
        self.assertIsNone(gate.parse_contexts({})[0])

    def test_refused_table_installs_nothing(self):
        self.assertTrue(gate.configure({"work": {"mode": "domain"}}))
        self.assertEqual(gate.CONTEXTS, {})


class RulesContract(unittest.TestCase):
    def setUp(self):
        self.table, _ = gate.parse_contexts(copy.deepcopy(TABLE))

    def test_values_parse(self):
        values, why = gate.parse_rules(rules_bytes(VALUES), self.table)
        self.assertIsNone(why)
        self.assertEqual(values["work"]["domain"], "example.org")

    def test_context_the_table_does_not_declare_refuses(self):
        rows = dict(VALUES, other={"email": "x@example.net", "domain": None})
        self.assertIsNone(gate.parse_rules(rules_bytes(rows), self.table)[0])

    def test_domain_not_the_emails_refuses(self):
        rows = dict(VALUES, work={"email": "someone@example.org", "domain": "example.net"})
        self.assertIsNone(gate.parse_rules(rules_bytes(rows), self.table)[0])

    def test_domain_on_exact_context_refuses(self):
        rows = dict(VALUES, personal={"email": "someone@example.com", "domain": "example.com"})
        self.assertIsNone(gate.parse_rules(rules_bytes(rows), self.table)[0])

    def test_repeated_email_refuses(self):
        rows = dict(VALUES, personal={"email": "someone@example.org", "domain": None})
        self.assertIsNone(gate.parse_rules(rules_bytes(rows), self.table)[0])

    def test_no_reason_echoes_a_value(self):
        rows = dict(VALUES, work={"email": "someone@example.org", "domain": "example.net"})
        _, why = gate.parse_rules(rules_bytes(rows), self.table)
        self.assertNotIn("example", why)


class Decision(unittest.TestCase):
    def setUp(self):
        missing = os.path.join(tempfile.gettempdir(), "no-such-folder-%d" % os.getpid(), "rules.json")
        self.assertIsNone(gate.configure(copy.deepcopy(TABLE), missing))

    def test_no_values_refuses_every_write(self):
        ok, why = gate.evaluate(gate.CONTEXTS["work"], meta("someone@example.org"))
        self.assertFalse(ok)
        self.assertIn("rules file unavailable", why)

    def with_values(self):
        gate._apply(VALUES)
        return gate.CONTEXTS["work"], gate.CONTEXTS["personal"]

    def test_own_and_in_domain_allow(self):
        work, personal = self.with_values()
        self.assertTrue(gate.evaluate(work, meta("someone@example.org"))[0])
        self.assertTrue(gate.evaluate(work, meta("colleague@example.org"))[0])
        self.assertTrue(gate.evaluate(personal, meta("someone@example.com"))[0])

    def test_other_context_account_allows(self):
        work, personal = self.with_values()
        self.assertTrue(gate.evaluate(work, meta("someone@example.com"))[0])
        self.assertTrue(gate.evaluate(personal, meta("SOMEONE@example.org"))[0])

    def test_outside_owner_blocks(self):
        work, personal = self.with_values()
        self.assertFalse(gate.evaluate(work, meta("x@example.net"))[0])
        self.assertFalse(gate.evaluate(personal, meta("colleague@example.org"))[0])
        self.assertFalse(gate.evaluate(work, meta("someone@example.com.evil.io"))[0])

    def test_public_blocks(self):
        work, _ = self.with_values()
        self.assertFalse(gate.evaluate(work, meta("someone@example.org", PUBLIC))[0])

    def test_unparsed_public_state_blocks(self):
        work, _ = self.with_values()
        saved, gate.LOG_PATH = gate.LOG_PATH, os.devnull
        try:
            self.assertFalse(gate.evaluate(work, "Sharing Status\nOwners: Owner (someone@example.org)")[0])
        finally:
            gate.LOG_PATH = saved

    def test_shared_drive_blocks(self):
        work, _ = self.with_values()
        self.assertFalse(gate.evaluate(work, "Owners: None available\nShared Drive ID: 0A")[0])


class AclJudgement(unittest.TestCase):
    ALLOW, DENY = True, False

    def test_trusted_owner_and_readers_pass(self):
        aces = [(self.ALLOW, False, 0x1F01FF, gate._SYSTEM), (self.ALLOW, False, 0x1200A9, USER)]
        self.assertIsNone(gate.judge_object(gate._ADMINISTRATORS, aces, True))

    def test_user_owner_refuses(self):
        self.assertTrue(gate.judge_object(USER, [], True))

    def test_user_write_ace_refuses(self):
        self.assertTrue(gate.judge_object(gate._SYSTEM, [(self.ALLOW, False, 0x2, USER)], True))

    def test_unprotected_dacl_refuses(self):
        self.assertTrue(gate.judge_object(gate._SYSTEM, [], False))

    def test_null_dacl_refuses(self):
        self.assertTrue(gate.judge_object(gate._SYSTEM, None, True))

    def test_inherit_only_and_deny_grant_nothing(self):
        aces = [(self.ALLOW, True, 0x1F01FF, USER), (self.DENY, False, 0x1F01FF, USER)]
        self.assertIsNone(gate.judge_object(gate._SYSTEM, aces, True))

    def test_unmapped_generic_write_refuses(self):
        self.assertTrue(gate.judge_object(gate._SYSTEM, [(self.ALLOW, False, 0x40000000, USER)], True))

    def test_ancestor_may_let_users_create_folders(self):
        self.assertIsNone(gate.judge_ancestor(gate._SYSTEM, [(self.ALLOW, False, 0x116, USER)], True))

    def test_ancestor_delete_child_refuses(self):
        self.assertTrue(gate.judge_ancestor(gate._SYSTEM, [(self.ALLOW, False, 0x40, USER)], True))

    def test_delete_is_accepted_only_on_the_volume_root(self):
        # Windows Sandbox's root: Authenticated Users hold Modify (0x1301bf), which carries DELETE.
        modify = [(self.ALLOW, False, 0x1301BF, USER)]
        root = os.environ["SystemDrive"] + "\\"
        self.assertIsNone(gate.judge_ancestor(gate._SYSTEM, modify, False, path=root))
        self.assertTrue(gate.judge_ancestor(gate._SYSTEM, modify, False, path=os.path.join(root, "ProgramData")))
        self.assertTrue(gate.judge_ancestor(gate._SYSTEM, modify, False))
        for right in (0x40, 0x40000, 0x80000):
            self.assertTrue(gate.judge_ancestor(gate._SYSTEM, [(self.ALLOW, False, right, USER)], False, path=root))

    def test_only_a_real_volume_root_is_one(self):
        root = os.environ["SystemDrive"] + "\\"
        self.assertTrue(gate.is_volume_root(root))
        for p in (os.environ["SystemRoot"], root[:2], "\\\\?\\" + root, root[:2] + "/"):
            self.assertFalse(gate.is_volume_root(p), p)
        unused = next(c + ":\\" for c in "DEFGHIJKLMNOPQRSTUVWXYZ" if not os.path.exists(c + ":\\"))
        self.assertFalse(gate.is_volume_root(unused), unused)


class AdminOnlyReader(unittest.TestCase):
    def test_missing_file_refuses(self):
        path = os.path.join(tempfile.gettempdir(), "no-such-folder-%d" % os.getpid(), "rules.json")
        self.assertIsNone(gate.read_admin_only(path)[0])

    def test_relative_path_refuses(self):
        self.assertIsNone(gate.read_admin_only("rules.json")[0])

    def test_a_folder_the_user_made_refuses(self):
        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "rules.json")
            with open(path, "wb") as f:
                f.write(rules_bytes(VALUES))
            raw, why = gate.read_admin_only(os.path.normpath(path))
            self.assertIsNone(raw)
            self.assertIn("owned by", why)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
