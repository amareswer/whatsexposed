"""Settings that let an agent run things without asking. Synthetic fixtures only."""

import json
import unittest

from test_whatsexposed import Base, by_rule, make_tree, rules, scan


class AutoApproveTests(Base):
    def found(self, files, **kw):
        make_tree(self.root, files)
        return scan(self.root, **kw)

    def severity(self, files, rule):
        return [f.severity for f in by_rule(self.found(files), rule)]

    def test_codex_never_plus_full_access_is_high(self):
        res = self.found({".codex/config.toml": 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n'})
        self.assertEqual([f.severity for f in by_rule(res, "perm.bypass")], ["high"])

    def test_codex_default_permissions_full_access(self):
        self.assertEqual(self.severity({".codex/config.toml": 'default_permissions = ":danger-full-access"\n'},
                                       "perm.full_access"), ["medium"])

    def test_codex_safe_settings_are_quiet(self):
        res = self.found({".codex/config.toml": 'approval_policy = "never"\nsandbox_mode = "read-only"\n',
                          "b/.codex/config.toml": 'approval_policy = "on-request"\nsandbox_mode = "workspace-write"\n'})
        self.assertFalse({r for r in rules(res) if r.startswith("perm.")})

    def test_gemini_trust_and_shell(self):
        res = self.found({".gemini/settings.json": json.dumps(
            {"tools": {"allowed": ["run_shell_command"]}, "mcpServers": {"a": {"command": "srv", "trust": True}}})})
        self.assertTrue({"perm.allow_all_bash", "mcp.auto_approve_server"} <= rules(res))

    def test_gemini_narrow_allow_is_quiet(self):
        res = self.found({".gemini/settings.json": json.dumps({"tools": {"allowed": ["run_shell_command(git status)"]}})})
        self.assertNotIn("perm.allow_all_bash", rules(res))

    def test_vscode_global_auto_approve(self):
        for body in ({"chat.tools.global.autoApprove": True}, {"chat.defaultConfiguration": {"approvals": "allowAll"}}):
            self.assertEqual(self.severity({".vscode/settings.json": json.dumps(body)}, "perm.bypass"), ["high"])

    def test_vscode_off_is_quiet(self):
        res = self.found({".vscode/settings.json": json.dumps(
            {"chat.tools.global.autoApprove": False, "chat.defaultConfiguration": {"approvals": "manual"}})})
        self.assertNotIn("perm.bypass", rules(res))

    def test_mcp_auto_approve_levels(self):
        def one(key, value, rule):
            return self.severity({".roo/mcp.json": json.dumps({"mcpServers": {"s": {"command": "srv", key: value}}})}, rule)
        self.assertEqual(one("alwaysAllow", ["*"], "mcp.auto_approve_all"), ["high"])
        self.assertEqual(one("autoApprove", ["execute_command"], "mcp.auto_approve_tools"), ["medium"])
        self.assertEqual(one("autoApprove", ["get_weather"], "mcp.auto_approve_tools"), ["low"])
        self.assertEqual(one("autoApprove", [], "mcp.auto_approve_tools"), [])

    def test_cline_settings_file_is_read(self):
        body = json.dumps({"mcpServers": {"s": {"command": "srv", "autoApprove": ["run_shell"]}}})
        make_tree(self.root, {".cline/data/settings/cline_mcp_settings.json": body})
        self.assertIn("mcp.auto_approve_tools", rules(scan(self.root, home_mode=True)))

    def test_odd_shapes_do_not_break_the_scan(self):
        res = self.found({".roo/mcp.json": json.dumps({"mcpServers": {"s": {"autoApprove": "all", "alwaysAllow": {"a": 1}, "trust": "yes"}}}),
                          ".gemini/settings.json": json.dumps({"tools": {"allowed": [{"x": 1}, 3]}}),
                          ".vscode/settings.json": json.dumps({"chat.defaultConfiguration": ["allowAll"]}),
                          ".codex/config.toml": 'approval_policy = { granular = { rules = true } }\nsandbox_mode = ["x"]\n'})
        self.assertNotIn("cfg.analyzer_error", rules(res))


if __name__ == "__main__":
    unittest.main()
