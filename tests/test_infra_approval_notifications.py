"""Approval notices for declaratively classified exec commands."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from gateway import infra_commands, policy_proxy


class InfraApprovalNotificationTests(unittest.TestCase):
    def run_infra_confirm(self, *, display_spec, command):
        captured = {}
        forwarded = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy_dir = root / "policy"
            policy_dir.mkdir()
            (policy_dir / "glab.yaml").write_text(yaml.safe_dump({
                "rules": [{
                    "match": {"tool": "^glab_api_write$"},
                    "action": "confirm",
                    "reason": "GitLab API mutation requires operator approval",
                    "notify_template": "🔐 ${tool} only",
                }]
            }))
            profile_path = root / "infra-exec-profiles.yaml"
            profile_path.write_text(yaml.safe_dump({
                "commands": {
                    "glab": {
                        "binary_path": "/opt/infra-bin/glab",
                        "policy_file": "glab.yaml",
                        "classifiers": [{
                        "pattern": r"^api (?!(?:https?:)?//)'?(?P<target>[A-Za-z0-9_/.%=&-]+)(?:[?][A-Za-z0-9_/.%?=&-]+)?'?(?: .*)?$",
                            "when": [r"(^| )-X POST( |$)"],
                            "tool": "glab_api_write",
                        }],
                        "approval_display": display_spec,
                    }
                }
            }))

            class CaptureTelegram:
                async def send_approval_request(self, **kwargs):
                    captured.update(kwargs)
                    return True

                async def edit_request_timeout(self, request_id):
                    pass

            async def fake_forward(bc, tool_name, arguments):
                forwarded.append((tool_name, arguments))
                return {"content": ["ok"], "structuredContent": None, "isError": False}

            with patch.dict(os.environ, {
                    "INFRA_EXEC_ENABLED": "1",
                    "INFRA_EXEC_PROFILES_FILE": str(profile_path),
                 }, clear=False), \
                 patch.object(policy_proxy, "POLICY_DIR", str(policy_dir)), \
                 patch.object(policy_proxy, "_notification_config", policy_proxy.NotificationConfig(
                     timeout=1, telegram_template="fallback ${tool}"
                 )), \
                 patch.object(policy_proxy, "_telegram_backend", CaptureTelegram()), \
                 patch.object(policy_proxy, "forward", fake_forward):
                policy_proxy._pending_requests.clear()
                policy_proxy._temp_allowances.clear()

                async def scenario():
                    bc = policy_proxy.BackendConfig(
                        name="exec", url="http://exec/mcp", transport="http"
                    )
                    status = policy_proxy.BackendStatus(name="exec", healthy=True)
                    handler = policy_proxy.make_policy_handler(bc, [], "run", status)
                    task = asyncio.create_task(handler(binary="glab", command=command))
                    for _ in range(100):
                        if policy_proxy._pending_requests or captured:
                            break
                        await asyncio.sleep(0.01)
                    if policy_proxy._pending_requests:
                        pending = next(iter(policy_proxy._pending_requests.values()))
                        pending.approved = True
                        pending.event.set()
                    return await task

                result = asyncio.run(scenario())
                policy_proxy._pending_requests.clear()
                policy_proxy._temp_allowances.clear()
        return captured, forwarded, result

    def test_infra_confirmation_uses_classified_action_and_safe_target(self):
        captured, forwarded, _ = self.run_infra_confirm(
            display_spec={"glab_api_write": ["target"]},
            command=["glab", "api", "projects/17/issues?token=do-not-show", "-X", "POST"],
        )
        self.assertEqual(captured["tool_name"], "run")  # policy identity stays unchanged
        self.assertEqual(captured["notify_text"], (
            "🔐 glab glab_api_write target=projects/17/issues\n"
            "Reason: GitLab API mutation requires operator approval"
        ))
        self.assertNotIn("do-not-show", captured["notify_text"])
        self.assertTrue(forwarded)
        self.assertEqual(forwarded[0][0], "run")

    def test_virtctl_notice_uses_classified_vm_and_context(self):
        profile = {
            "required_options": {"context": "--context"},
            "classifiers": [{
                "pattern": r"^(?P<operation>start|stop) (?P<vm>[A-Za-z0-9][A-Za-z0-9_.-]*)(?: .*)?$",
                "tool": "virtctl_{operation}",
            }],
            "approval_display": {"virtctl_stop": ["context", "vm"]},
        }
        action, fields, _ = infra_commands._classify(
            ["virtctl", "stop", "vm-41", "--context", "stage"], profile
        )
        self.assertEqual(action, "virtctl_stop")
        self.assertEqual(
            infra_commands.format_approval_notice("virtctl", action, fields, profile, "Approval required"),
            "🔐 virtctl virtctl_stop context=stage vm=vm-41\nReason: Approval required",
        )

    def test_kubectl_notice_uses_classified_resource_identity(self):
        profile = {
            "required_options": {"context": "--context"},
            "strip_options": ["-n", "--namespace"],
            "classifiers": [{
                "pattern": r"^delete (?P<kind>[A-Za-z][A-Za-z0-9]*) (?P<name>[A-Za-z0-9_.-]+)(?: .*)?$",
                "tool": "resources_delete",
            }],
            "approval_display": {"resources_delete": ["context", "kind", "name"]},
        }
        action, fields, _ = infra_commands._classify(
            ["kubectl", "--context", "prod", "delete", "deployment", "shop", "-n", "retail"],
            profile,
        )
        self.assertEqual(action, "resources_delete")
        self.assertEqual(
            infra_commands.format_approval_notice("kubectl", action, fields, profile, "Approval required"),
            "🔐 kubectl resources_delete context=prod kind=deployment name=shop\nReason: Approval required",
        )

    def test_configured_display_field_missing_fails_closed(self):
        with self.assertRaises(ValueError):
            infra_commands.format_approval_notice(
                "virtctl",
                "virtctl_stop",
                {"vm": "vm-41"},
                {"approval_display": {"virtctl_stop": ["context", "vm"]}},
                "Approval required",
            )

    def test_infra_confirmation_without_display_spec_fails_closed(self):
        captured, forwarded, result = self.run_infra_confirm(
            display_spec={},
            command=["glab", "api", "projects/17/issues", "-X", "POST"],
        )
        self.assertFalse(captured)
        self.assertFalse(forwarded)
        if isinstance(result, str):
            result_text = result
        else:
            result_text = " ".join(getattr(item, "text", "") for item in result.content)
        self.assertIn("ACCESS DENIED", result_text)


if __name__ == "__main__":
    unittest.main()
