"""Normalize infrastructure argv for gateway-owned policy evaluation."""
import hashlib
import json
import os
import re
import shlex
from pathlib import Path

BINARIES = frozenset(("ssh", "kubectl", "virtctl", "glab"))
POLICY = Path(__file__).with_name("infra_policy.yaml")
SSH_OPTIONS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh",
                         "env", "busybox", "timeout", "nice", "stdbuf", "xargs",
                         "perl", "ruby", "node", "php", "lua", "awk", "gawk", "mawk",
                         "script", "vi", "vim", "less", "more", "man"))


def _context(args):
    if "--" in args:
        args = args[:args.index("--")]
    values = []
    for i, arg in enumerate(args):
        if arg == "--context":
            if i + 1 >= len(args) or args[i + 1].startswith("-"):
                raise ValueError("context value required")
            values.append(args[i + 1])
        elif arg.startswith("--context="):
            values.append(arg.split("=", 1)[1])
    if len(values) != 1 or not values[0]:
        raise ValueError("exactly one explicit --context is required")
    return values[0]


def _glab_tool(args):
    args = list(args)
    while args and (args[0] in ("-R", "--repo") or args[0].startswith("--repo=")):
        if args[0] in ("-R", "--repo"):
            if len(args) < 2:
                raise ValueError("repository value required")
            del args[:2]
        else:
            del args[0]
    if not args or args[0] in ("help", "--help", "-h"):
        return "glab_help"
    if args[0] in ("version", "--version", "-v"):
        return "glab_version"
    if args[0] == "api":
        if (len(args) < 2 or args[1].startswith("-") or "//" in args[1]
                or not re.fullmatch(r"[A-Za-z0-9_/.%?=&-]+", args[1])):
            raise ValueError("a relative GitLab API endpoint is required")
        method = None
        fields = False
        for i, arg in enumerate(args[1:], 1):
            if arg in ("-X", "--method"):
                if i + 1 >= len(args):
                    raise ValueError("missing API method")
                method = args[i + 1].upper()
            elif arg.startswith(("--method=", "-X")):
                method = arg.split("=", 1)[1].upper() if "=" in arg else arg[2:].upper()
            elif arg in ("-f", "-F", "--field", "--raw-field", "--input") or arg.startswith(
                    ("--field=", "--raw-field=", "--input=", "-f", "-F")):
                fields = True
        method = method or ("POST" if fields else "GET")
        return "glab_api_read" if method in ("GET", "HEAD") else "glab_api_write"
    if len(args) == 1:
        raise ValueError("unknown glab operation")
    group, action = args[:2]
    allowed = {
        "auth": {"status"}, "variable": {"list", "ls", "get", "export", "set", "new", "create", "update", "delete"},
        "schedule": {"list", "create", "update", "delete", "run"},
        "mr": {"list", "view", "diff", "changes", "approvals", "create", "update",
               "close", "merge", "approve", "reopen", "checkout"},
        "issue": {"list", "view", "create", "update", "close", "reopen"},
        "pipeline": {"list", "view", "status", "run", "retry", "cancel"},
        "release": {"list", "view", "download", "create", "update", "delete", "upload"},
        "repo": {"view"},
    }
    if action not in allowed.get(group, set()):
        raise ValueError("unknown glab operation")
    if group == "variable" and action in ("ls", "new", "create", "update"):
        action = "list" if action == "ls" else "set"
    return f"glab_{group}_{action}"


def classify(command, config):
    if not isinstance(command, list) or not command or not all(isinstance(a, str) for a in command):
        raise ValueError("command must be an argv list")
    binary, *args = command
    if binary not in BINARIES or any("\x00" in a or "\n" in a or "\r" in a for a in command):
        raise ValueError("invalid infrastructure command")
    forbidden = {
        "kubectl": ("--server", "-s", "--cluster", "--user", "--username", "--password",
                    "--tls-server-name", "--kubeconfig", "--token", "--as", "--as-group",
                    "--certificate-authority", "--client-certificate", "--client-key",
                    "--insecure-skip-tls-verify", "--raw", "--proxy-url"),
        "virtctl": ("--server", "-s", "--cluster", "--user", "--username", "--password",
                    "--tls-server-name", "--kubeconfig", "--token", "--as",
                    "--insecure-skip-tls-verify", "--proxy-url"),
        "glab": ("--token", "--password", "--client-secret", "--private-key",
                 "--config", "--hostname", "--header", "-H"),
    }
    if any(a == flag or a.startswith(flag + "=") or (flag == "-H" and a.startswith("-H"))
           or (flag == "-s" and a.startswith("-s") and not a.startswith("--"))
           for a in args for flag in forbidden.get(binary, ())):
        raise ValueError("caller-controlled connection or credential options are prohibited")
    if binary == "glab":
        for i, arg in enumerate(args):
            repo = None
            if arg in ("-R", "--repo"):
                if i + 1 >= len(args):
                    raise ValueError("repository value required")
                repo = args[i + 1]
            elif arg.startswith("--repo="):
                repo = arg.split("=", 1)[1]
            elif arg.startswith("-R") and len(arg) > 2:
                repo = arg[2:]
            if repo is not None and not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+", repo):
                raise ValueError("repository must be a GitLab project path")
    if binary == "ssh":
        if len(args) < 2 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", args[0]):
            raise ValueError("SSH requires a host and remote command without client options")
        remote = shlex.split(args[1]) if len(args) == 2 else args[1:]
        if not remote:
            raise ValueError("SSH remote command required")
        sudo = remote[0] == "sudo"
        executable = remote[1:] if sudo else remote
        if not executable or executable[0].startswith("-"):
            raise ValueError("invalid sudo command")
        name = os.path.basename(executable[0]).lower()
        if name in SSH_OPTIONS or name.startswith("python") or name == "sudo":
            raise ValueError("remote interpreters and launchers are prohibited")
        if name == "find" and any(a in ("-exec", "-execdir", "-ok", "-okdir") for a in executable[1:]):
            raise ValueError("remote find execution is prohibited")
        safe = shlex.join([name, *executable[1:]])
        patterns = config.get("ssh_safe_patterns", {}).get(name, [])
        tool = "ssh_safe" if not sudo and executable[0] == name and any(re.fullmatch(p, safe) for p in patterns) else "ssh_execute"
        return tool, {"host": args[0], "sudo": sudo}
    if binary in ("kubectl", "virtctl"):
        ctx = _context(args)
        remaining = []
        skip = False
        for a in args:
            if a == "--":
                break
            if skip:
                skip = False
            elif a == "--context":
                skip = True
            elif not a.startswith("--context="):
                remaining.append(a)
        if not remaining or remaining[0].startswith("-"):
            raise ValueError("operation must precede other options")
        op = remaining[0]
        if binary == "virtctl":
            if op not in ("start", "stop", "restart", "pause", "unpause", "console", "ssh", "port-forward"):
                raise ValueError("unknown virtctl operation")
            if len(remaining) < 2 or remaining[1].startswith("-"):
                raise ValueError("VM target required")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", remaining[1]):
                raise ValueError("invalid VM target")
            return "virtctl_" + op.replace("-", "_"), {"context": ctx, "vm": remaining[1], "operation": op}
        mapping = {"get": "resources_get", "apply": "resources_create_or_update",
                   "create": "resources_create_or_update", "delete": "resources_delete",
                   "exec": "pods_exec", "run": "pods_run"}
        if op not in mapping:
            raise ValueError("unknown kubectl operation")
        target = remaining[1] if len(remaining) > 1 else ""
        if target and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]*", target):
            target = "[options]"
        return mapping[op], {"context": ctx, "operation": op, "target": target}
    return _glab_tool(args), {}


def load_policy():
    import yaml
    raw = POLICY.read_bytes()
    return yaml.safe_load(raw), hashlib.sha256(raw).hexdigest()


def redacted_command(command):
    # Keep the operation visible. Arguments may contain credentials, manifests,
    # GitLab variables or remote command output requests.
    binary = command[0]
    if binary == "glab":
        return [binary, _glab_tool(command[1:]), "[arguments withheld]"]
    if binary == "ssh":
        parts = command[2:]
        safe = []
        hide = False
        for arg in parts:
            if hide:
                safe.append("[redacted]")
                hide = False
            elif re.match(r"(?i)^--?(password|token|secret|private-key|api-key)(=|$)", arg):
                safe.append(arg.split("=", 1)[0] + ("=[redacted]" if "=" in arg else ""))
                hide = "=" not in arg
            else:
                safe.append(re.sub(r"(?i)(--?(?:password|token|secret|private-key|api-key)=)[^\s]+",
                                   r"\1[redacted]", arg))
        return [binary, command[1] if len(command) > 1 else "", *safe]
    return [binary, "[arguments withheld; see classified target]"]


def execution_command(command, env):
    """Build the trusted argv without passing SSH arguments through a remote shell."""
    binary = command[0]
    path = env.get("INFRA_EXEC_BINARY", "")
    if not os.path.isabs(path) or os.path.basename(path) != binary:
        raise ValueError("trusted executable path is not configured")
    if binary != "ssh":
        return command, path
    _, host, *parts = command
    remote = shlex.split(parts[0]) if len(parts) == 1 else parts
    if remote and remote[0] == "sudo":
        remote = ["sudo", "-n", "--", *remote[1:]]
    args = [path, "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes"]
    if env.get("INFRA_SSH_USER"):
        args += ["-l", env["INFRA_SSH_USER"]]
    if env.get("INFRA_SSH_KEY_PATH"):
        args += ["-i", env["INFRA_SSH_KEY_PATH"]]
    return [*args, "--", host, shlex.join(remote)], path


def resolve_rule(arguments, policy_dir, evaluate):
    """Resolve the current command using only gateway-owned files and secrets."""
    import yaml

    command = arguments.get("command")
    if (not command or arguments.get("binary") != command[0]
            or arguments.get("env") or arguments.get("cwd")):
        raise ValueError("binary mismatch or caller environment/working directory supplied")
    config, config_hash = load_policy()
    tool, fields = classify(command, config)
    binary = command[0]
    profile_file = os.environ.get("INFRA_EXEC_PROFILES_FILE")
    if not profile_file:
        raise ValueError("infrastructure execution profiles are not configured")
    raw_profiles = Path(profile_file).read_bytes()
    profiles = yaml.safe_load(raw_profiles) or {}
    profile = profiles.get(binary)
    if not isinstance(profile, dict):
        raise ValueError("trusted execution profile is missing")
    path = profile.get("binary_path", "")
    if not os.path.isabs(path) or os.path.basename(path) != binary:
        raise ValueError("invalid trusted binary path")
    env = {"INFRA_EXEC_BINARY": path}
    for key, source in profile.get("env", {}).items():
        if not isinstance(source, str) or not re.fullmatch(r"env:[A-Z0-9_]+", source):
            raise ValueError("profile environment must reference a gateway variable")
        value = os.environ.get(source[4:])
        if not value:
            raise ValueError("required gateway credential or configuration is missing")
        env[key] = value
    if tool == "ssh_safe" or binary == "virtctl":
        policy_text, fingerprint = yaml.safe_dump(config), config_hash
    else:
        filename = {"ssh": "ssh.yaml", "kubectl": "k8s.yaml",
                    "glab": "../glab-wrapper.yaml"}[binary]
        raw = (Path(policy_dir) / filename).read_bytes()
        policy_text = raw.decode("utf-8")
        fingerprint = hashlib.sha256(raw).hexdigest()
    # SSH's existing policy uses ssh_execute for commands outside the safe list.
    rule = evaluate(policy_text, tool, fields)
    if rule.get("action") not in ("allow", "confirm", "confirm-hard", "deny"):
        raise ValueError("unsupported infrastructure policy action")
    if rule.get("action") == "deny":
        raise ValueError("infrastructure operation denied by policy")
    rule = {k: v for k, v in rule.items() if k in
            ("action", "reason", "notify_template", "timeout")}
    rule["match"] = {"tool": "^run$"}
    rule["inject"] = {"env": env}
    # Session grants apply to this exact invocation and policy revision.
    digest = hashlib.sha256(json.dumps(
        [config_hash, fingerprint, hashlib.sha256(raw_profiles).hexdigest(), command],
        separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return rule, int(digest[:15], 16), fields
