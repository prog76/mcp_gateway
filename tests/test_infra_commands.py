import os
import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from gateway import infra_commands as infra
from gateway.policy_proxy import evaluate_policy_content
from gateway import policy_proxy as proxy


@pytest.fixture
def profiles(tmp_path, monkeypatch):
    p = tmp_path / "policy"
    p.mkdir()
    (p / "ssh.yaml").write_text('rules:\n  - match: {tool: "^ssh_execute$"}\n    action: confirm\n')
    (p / "k8s.yaml").write_text(
        'rules:\n  - match: {tool: "^resources_get$", context: "^test$"}\n    action: allow\n')
    (tmp_path / "glab-wrapper.yaml").write_text(
        'rules:\n  - match: {tool: "^glab_api_read$"}\n    action: allow\n'
        '  - match: {tool: "^glab_api_write$"}\n    action: confirm\n')
    f = tmp_path / "profiles.yaml"
    f.write_text(yaml.safe_dump({b: {"binary_path": "/usr/bin/" + b}
                                 for b in infra.BINARIES}))
    monkeypatch.setenv("INFRA_EXEC_PROFILES_FILE", str(f))
    return p


def decide(command, p, **kwargs):
    return infra.resolve_rule({"binary": command[0], "command": command, **kwargs},
                              p, evaluate_policy_content)


def test_policy_decisions(profiles):
    assert decide(["ssh", "host", "hostname"], profiles)[0]["action"] == "allow"
    assert decide(["ssh", "host", "systemctl", "status"], profiles)[0]["action"] == "confirm"
    assert decide(["kubectl", "--context", "test", "get", "pods"], profiles)[0]["action"] == "allow"
    assert decide(["glab", "api", "user"], profiles)[0]["action"] == "allow"
    assert decide(["glab", "api", "projects", "-f", "name=test"], profiles)[0]["action"] == "confirm"
    assert decide(["virtctl", "--context", "test", "start", "vm1"], profiles)[0]["action"] == "confirm"


@pytest.mark.parametrize("command", [
    ["kubectl", "get", "pods"],
    ["kubectl", "--context", "test", "get", "pods", "--server=https://other"],
    ["kubectl", "--context", "test", "get", "pods", "--cluster=other"],
    ["kubectl", "exec", "pod", "--", "--context", "test"],
    ["virtctl", "start", "vm1"],
    ["ssh", "-o", "host", "id"],
    ["ssh", "host", "bash", "-c", "id"],
    ["glab", "api", "user", "--token=secret"],
    ["glab", "api", "https://evil.example"],
    ["glab", "mr", "view", "-R", "https://evil.example/repo"],
])
def test_invalid_commands_rejected(profiles, command):
    with pytest.raises(ValueError):
        decide(command, profiles)


def test_caller_cannot_supply_credentials(profiles):
    with pytest.raises(ValueError):
        decide(["glab", "api", "user"], profiles, env={"GITLAB_TOKEN": "caller"})


def test_ssh_remote_argv_is_quoted():
    argv, path = infra.execution_command(["ssh", "host", "echo", "a; id"],
                                         {"INFRA_EXEC_BINARY": "/usr/bin/ssh"})
    assert path == "/usr/bin/ssh"
    assert argv[-1] == "echo 'a; id'"


def test_session_scope_changes_with_command(profiles):
    a = decide(["ssh", "host", "systemctl", "status"], profiles)[1]
    b = decide(["ssh", "other", "systemctl", "status"], profiles)[1]
    assert a != b


def test_handler_injects_only_trusted_profile(profiles, monkeypatch):
    monkeypatch.setenv("INFRA_EXEC_ENABLED", "1")
    monkeypatch.setattr(proxy, "POLICY_DIR", str(profiles))
    forwarded = []

    async def forward(bc, tool, args):
        forwarded.append(args)
        return {"content": ["ok"], "structuredContent": {"ok": True}}

    monkeypatch.setattr(proxy, "forward", forward)
    bc = SimpleNamespace(name="exec", default_deny="denied")
    status = SimpleNamespace(healthy=True)
    handler = proxy.make_policy_handler(bc, [], "run", status)
    result = asyncio.run(handler(binary="kubectl", command=["kubectl", "--context", "test", "get", "pods"]))
    assert forwarded[0]["env"] == {"INFRA_EXEC_BINARY": "/usr/bin/kubectl"}
    assert result.structuredContent == {"ok": True}
    denied = asyncio.run(handler(binary="kubectl", command=["kubectl", "get", "pods"]))
    assert "DENIED" in denied
    assert len(forwarded) == 1
