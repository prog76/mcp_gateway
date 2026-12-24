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
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    (policy_dir / "k8s.yaml").write_text(
        'rules:\n  - match: {tool: "^resources_get$", context: "^test$"}\n    action: allow\n'
        '  - match: {tool: "^resources_create_or_update$"}\n    action: confirm\n')
    (tmp_path / "glab-wrapper.yaml").write_text(
        'rules:\n  - match: {tool: "^glab_api_read$"}\n    action: allow\n'
        '  - match: {tool: "^glab_api_write$"}\n    action: confirm\n')
    config_path = Path(__file__).parents[1] / "docs" / "infra-exec-profiles.example.yaml"
    config = yaml.safe_load(config_path.read_text())
    for binary, profile in config["commands"].items():
        profile["binary_path"] = f"/usr/bin/{binary}"
    f = tmp_path / "profiles.yaml"
    f.write_text(yaml.safe_dump(config))
    monkeypatch.setenv("INFRA_EXEC_PROFILES_FILE", str(f))
    monkeypatch.setenv("INFRA_SSH_USER", "test-user")
    monkeypatch.setenv("INFRA_SSH_KEY_PATH", "/tmp/key")
    monkeypatch.setenv("INFRA_KUBECONFIG", "/tmp/kubeconfig")
    monkeypatch.setenv("INFRA_GITLAB_TOKEN", "test-token")
    monkeypatch.setenv("INFRA_GITLAB_HOST", "gitlab.example")
    return policy_dir


def decide(command, policy_dir, **kwargs):
    return infra.resolve_rule({"binary": command[0], "command": command, **kwargs},
                              policy_dir, evaluate_policy_content)


def test_policy_decisions_are_driven_by_external_config(profiles):
    assert decide(["ssh", "host", "hostname"], profiles)[0]["action"] == "allow"
    assert decide(["ssh", "host", "systemctl", "status"], profiles)[0]["action"] == "confirm"
    assert decide(["kubectl", "--context", "test", "get", "pods"], profiles)[0]["action"] == "allow"
    assert decide(["kubectl", "--context=test", "apply", "-f", "deployment.yaml"], profiles)[0]["action"] == "confirm"
    assert decide(["glab", "api", "user"], profiles)[0]["action"] == "allow"
    assert decide(["glab", "api", "projects", "-f", "name=test"], profiles)[0]["action"] == "confirm"
    assert decide(["glab", "api", "projects", "-XPOST"], profiles)[0]["action"] == "confirm"
    assert decide(["glab", "api", "projects", "--method", "GET"], profiles)[0]["action"] == "allow"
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
    argv, path = infra.execution_command(
        ["ssh", "host", "echo", "a; id"],
        {"INFRA_EXEC_BINARY": "/usr/bin/ssh"},
        {"execution": "ssh_remote", "ssh": {"strict_host_key_checking": True}})
    assert path == "/usr/bin/ssh"
    assert argv[-1] == "echo 'a; id'"


def test_session_scope_changes_with_command(profiles):
    a = decide(["ssh", "host", "systemctl", "status"], profiles)[1]
    b = decide(["ssh", "other", "systemctl", "status"], profiles)[1]
    assert a != b


def test_profiles_are_extensible_without_adding_a_binary_to_code(profiles, monkeypatch, tmp_path):
    import os

    config_path = Path(os.environ["INFRA_EXEC_PROFILES_FILE"])
    config = yaml.safe_load(config_path.read_text())
    config["commands"]["customctl"] = {
        "binary_path": "/opt/tools/customctl",
        "classifiers": [{"pattern": "^inspect (?P<target>[A-Za-z0-9_.-]+)$",
                         "tool": "custom_inspect"}],
        "policy_rules": [{"match": {"tool": "^custom_inspect$"}, "action": "allow"}],
    }
    config_path.write_text(yaml.safe_dump(config))
    monkeypatch.setenv("INFRA_EXEC_PROFILES_FILE", str(config_path))
    assert infra.configured("customctl")
    assert decide(["customctl", "inspect", "one"], profiles)[0]["action"] == "allow"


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
    assert forwarded[0]["env"]["INFRA_EXEC_BINARY"] == "/usr/bin/kubectl"
    assert forwarded[0]["env"]["KUBECONFIG"] == "/tmp/kubeconfig"
    assert result.structuredContent == {"ok": True}
    denied = asyncio.run(handler(binary="kubectl", command=["kubectl", "get", "pods"]))
    assert "DENIED" in denied
    assert len(forwarded) == 1
