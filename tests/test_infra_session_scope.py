import unittest
from gateway.infra_commands import _allowance_index

class AllowanceScopeTests(unittest.TestCase):
    def key(self, command, host="VDI-LS", tool="ssh_execute", rule=None,
            profiles=b"profile", policy=b"policy", scope=True):
        return _allowance_index(profiles, policy, command, tool, {"host": host},
                                {"session_scope_fields": ["host"]} if scope else {},
                                rule or {"action": "confirm"})

    def test_same_host_and_rule_reuses_grant(self):
        self.assertEqual(self.key(["ssh", "VDI-LS", "git", "add"]),
                         self.key(["ssh", "VDI-LS", "git", "commit"]))

    def test_separates_host_tool_rule_and_configuration(self):
        base = self.key(["ssh", "VDI-LS", "git", "add"])
        for kw in ({"host": "other"}, {"tool": "other"},
                   {"rule": {"action": "confirm-hard"}}, {"profiles": b"changed"},
                   {"policy": b"changed"}):
            self.assertNotEqual(base, self.key(["ssh", "VDI-LS", "git", "add"], **kw))

    def test_default_remains_command_specific(self):
        self.assertNotEqual(self.key(["ssh", "VDI-LS", "a"], scope=False),
                            self.key(["ssh", "VDI-LS", "b"], scope=False))

    def test_invalid_scope_fails_closed(self):
        for scope in ([], ["missing"], "host"):
            with self.assertRaises(ValueError):
                _allowance_index(b"p", b"r", ["ssh"], "ssh_execute", {"host": "h"},
                                 {"session_scope_fields": scope}, {"action": "confirm"})

if __name__ == "__main__":
    unittest.main()
