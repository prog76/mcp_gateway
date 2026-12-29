"""Config-driven validation and policy routing for trusted CLI commands."""
import hashlib
import json
import os
import re
import shlex
from pathlib import Path


def _option_values(argv, name):
    values = []
    remaining = []
    i = 0
    while i < len(argv):
        value = argv[i]
        if value == "--":
            remaining.extend(argv[i:])
            break
        if value == name:
            if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
                raise ValueError(f"{name} requires a value")
            values.append(argv[i + 1])
            i += 2
            continue
        if value.startswith(name + "="):
            values.append(value.split("=", 1)[1])
            i += 1
            continue
        if name.startswith("-") and not name.startswith("--") and value.startswith(name) and len(value) > len(name):
            values.append(value[len(name):])
            i += 1
            continue
        remaining.append(value)
        i += 1
    return values, remaining


def _classify(command, profile):
    """Apply a profile's declarative argv classifiers and reject patterns."""
    binary, *argv = command
    if any(re.search(pattern, arg) for pattern in profile.get("reject_args", []) for arg in argv):
        raise ValueError("command contains a prohibited argument")

    fields = {}
    for spec in profile.get("option_value_patterns", []):
        values, _ = _option_values(argv, spec["option"])
        if any(not re.fullmatch(spec["pattern"], value) for value in values):
            raise ValueError("command option value is not permitted")
    mode = profile.get("execution", "argv")
    source = "argv"
    if mode == "ssh_remote":
        host_pattern = profile.get("host_pattern", r"[A-Za-z0-9][A-Za-z0-9._:-]*")
        if len(argv) < 2 or not re.fullmatch(host_pattern, argv[0]):
            raise ValueError("remote command requires an approved host")
        host = argv[0]
        remote = shlex.split(argv[1]) if len(argv) == 2 else argv[1:]
        if not remote:
            raise ValueError("remote command is required")
        if remote[0] == profile.get("sudo_prefix", "sudo"):
            fields["sudo"] = True
        else:
            fields["sudo"] = False
        remote_name = os.path.basename(remote[1] if fields["sudo"] and len(remote) > 1
                                       else remote[0]).lower()
        if remote_name in profile.get("reject_remote_binaries", []):
            raise ValueError("remote command launcher is prohibited")
        if remote_name.startswith(tuple(profile.get("reject_remote_prefixes", []))):
            raise ValueError("remote command interpreter is prohibited")
        if remote_name in profile.get("remote_option_reject_binaries", {}):
            blocked = profile["remote_option_reject_binaries"][remote_name]
            if any(arg in blocked for arg in remote[1:]):
                raise ValueError("remote command option is prohibited")
        fields["host"] = host
        classifier_argv = remote
        source = "remote"
    elif mode != "argv":
        raise ValueError("unsupported execution profile mode")
    else:
        classifier_argv = argv

    for option in profile.get("strip_options", []):
        _, classifier_argv = _option_values(classifier_argv, option)

    for field, option in profile.get("required_options", {}).items():
        values, classifier_argv = _option_values(classifier_argv, option)
        if len(values) != 1 or not values[0]:
            raise ValueError(f"exactly one {option} value is required")
        fields[field] = values[0]

    match_text = shlex.join(classifier_argv)
    for classifier in profile.get("classifiers", []):
        if classifier.get("source", "argv") != source:
            continue
        match = re.fullmatch(classifier["pattern"], match_text)
        if not match:
            continue
        if any(not re.search(pattern, match_text) for pattern in classifier.get("when", [])):
            continue
        captures = {key: value for key, value in match.groupdict().items() if value is not None}
        for key, aliases in classifier.get("aliases", {}).items():
            if key in captures:
                captures[key] = aliases.get(captures[key], captures[key])
        merged = {**fields, **captures}
        merged.update(classifier.get("fields", {}))
        try:
            tool = classifier.get("tool", "").format(**merged)
        except (KeyError, ValueError) as exc:
            raise ValueError("invalid classifier tool template") from exc
        if not tool:
            raise ValueError("classifier has no tool name")
        return tool, merged, classifier_argv

    fallback = profile.get("fallback_tool")
    if fallback:
        return fallback, fields, classifier_argv
    raise ValueError("command does not match a configured classifier")


def configured(binary):
    """Return whether the external profile file defines this executable."""
    import yaml

    profile_file = os.environ.get("INFRA_EXEC_PROFILES_FILE")
    if not profile_file:
        return False
    try:
        config = yaml.safe_load(Path(profile_file).read_bytes()) or {}
    except (OSError, yaml.YAMLError):
        return False
    return binary in config.get("commands", config)


def redacted_command(command, tool, fields, profile):
    visible = [command[0], tool]
    for name in profile.get("display_fields", []):
        if name in fields:
            visible.append(f"{name}={fields[name]}")
    return [*visible, "[arguments withheld]"]


def format_approval_notice(binary, classified_action, fields, profile, reason):
    """Build the mandatory, redacted approval body for an infra command."""
    if not isinstance(binary, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", binary):
        raise ValueError("invalid binary for approval display")
    if not isinstance(classified_action, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", classified_action):
        raise ValueError("invalid classified action for approval display")
    display_map = profile.get("approval_display", {})
    if not isinstance(display_map, dict):
        raise ValueError("approval display map is invalid")
    names = display_map.get(classified_action)
    if not isinstance(names, list) or not names:
        raise ValueError("approval action has no safe display fields")
    if any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name) for name in names):
        raise ValueError("approval display fields are invalid")
    if len(set(names)) != len(names):
        raise ValueError("approval display fields contain duplicates")

    details = []
    for name in names:
        value = fields.get(name)
        if not isinstance(value, (str, int, bool)):
            raise ValueError(f"approval display field {name!r} is missing or unsafe")
        rendered = str(value)
        if (not rendered or len(rendered) > 256
                or any(ord(char) < 32 or ord(char) == 127 for char in rendered)):
            raise ValueError(f"approval display field {name!r} is not safe to display")
        details.append(f"{name}={rendered}")

    return f"🔐 {binary} {classified_action} {' '.join(details)}\nReason: {reason}"


def execution_command(command, env, profile):
    """Resolve a configured binary and apply the optional SSH argv adapter."""
    binary = command[0]
    path = env.get("INFRA_EXEC_BINARY", "")
    if not os.path.isabs(path) or os.path.basename(path) != binary:
        raise ValueError("trusted executable path is not configured")
    if profile.get("execution", "argv") != "ssh_remote":
        return command, path

    _, host, *parts = command
    remote = shlex.split(parts[0]) if len(parts) == 1 else parts
    ssh = profile.get("ssh", {})
    if remote and remote[0] == profile.get("sudo_prefix", "sudo"):
        if ssh.get("noninteractive_sudo", True):
            remote = [profile.get("sudo_prefix", "sudo"), "-n", "--", *remote[1:]]
    args = [path, "-T", "-o", "BatchMode=yes"]
    if ssh.get("strict_host_key_checking", True):
        args += ["-o", "StrictHostKeyChecking=yes"]
    if ssh.get("user_env") and env.get(ssh["user_env"]):
        args += ["-l", env[ssh["user_env"]]]
    if ssh.get("key_env") and env.get(ssh["key_env"]):
        args += ["-i", env[ssh["key_env"]]]
    return [*args, "--", host, shlex.join(remote)], path


def _allowance_index(raw_profiles, raw_policy, command, tool, fields, profile, rule):
    """Keep grants command-specific unless a profile explicitly scopes them."""
    scope_names = profile.get("session_scope_fields")
    if scope_names is None:
        identity = [hashlib.sha256(raw_profiles).hexdigest(),
                    hashlib.sha256(raw_policy).hexdigest(), command]
    else:
        if (not isinstance(scope_names, list) or not scope_names
                or any(not isinstance(name, str) or name not in fields
                       or not isinstance(fields[name], (str, bool, int))
                       for name in scope_names)):
            raise ValueError("invalid infrastructure session scope")
        identity = [hashlib.sha256(raw_profiles).hexdigest(),
                    hashlib.sha256(raw_policy).hexdigest(), command[0], tool,
                    rule, {name: fields[name] for name in scope_names}]
    digest = hashlib.sha256(json.dumps(
        identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()).hexdigest()
    return int(digest[:15], 16)


def resolve_rule(arguments, policy_dir, evaluate):
    """Resolve a command with only externally supplied profiles and policies."""
    import yaml

    command = arguments.get("command")
    if (not isinstance(command, list) or not command
            or not all(isinstance(arg, str) for arg in command)
            or arguments.get("binary") != command[0]
            or arguments.get("env") or arguments.get("cwd")):
        raise ValueError("invalid command or caller environment/working directory supplied")
    if any(any(char in arg for char in ("\x00", "\n", "\r")) for arg in command):
        raise ValueError("command contains a prohibited control character")

    profile_file = os.environ.get("INFRA_EXEC_PROFILES_FILE")
    if not profile_file:
        raise ValueError("infrastructure execution profiles are not configured")
    raw_profiles = Path(profile_file).read_bytes()
    config = yaml.safe_load(raw_profiles) or {}
    profiles = config.get("commands", config)
    profile = profiles.get(command[0])
    if not isinstance(profile, dict):
        raise ValueError("trusted execution profile is missing")
    tool, fields, _ = _classify(command, profile)

    path = profile.get("binary_path", "")
    if not os.path.isabs(path) or os.path.basename(path) != command[0]:
        raise ValueError("invalid trusted binary path")
    env = {"INFRA_EXEC_BINARY": path}
    env["INFRA_EXEC_MODE"] = profile.get("execution", "argv")
    ssh_profile = profile.get("ssh", {})
    env["INFRA_EXEC_SUDO_PREFIX"] = profile.get("sudo_prefix", "sudo")
    env["INFRA_EXEC_SSH_STRICT"] = str(ssh_profile.get("strict_host_key_checking", True)).lower()
    env["INFRA_EXEC_SSH_NONINTERACTIVE_SUDO"] = str(ssh_profile.get("noninteractive_sudo", True)).lower()
    env["INFRA_EXEC_SSH_USER_ENV"] = ssh_profile.get("user_env", "")
    env["INFRA_EXEC_SSH_KEY_ENV"] = ssh_profile.get("key_env", "")
    for key, source in profile.get("env", {}).items():
        if not isinstance(source, str) or not re.fullmatch(r"env:[A-Z0-9_]+", source):
            raise ValueError("profile environment must reference a gateway variable")
        value = os.environ.get(source[4:])
        if not value:
            raise ValueError("required gateway credential or configuration is missing")
        env[key] = value

    if profile.get("policy_rules"):
        raw_policy = yaml.safe_dump({"rules": profile["policy_rules"]}).encode("utf-8")
    else:
        policy_path = (Path(policy_dir) / profile.get("policy_file", "")).resolve()
        policy_root = Path(policy_dir).resolve().parent
        if not profile.get("policy_file") or not policy_path.is_relative_to(policy_root):
            raise ValueError("policy file is outside the configured policy root")
        raw_policy = policy_path.read_bytes()
    rule = evaluate(raw_policy.decode("utf-8"), tool, fields)
    if rule.get("action") not in ("allow", "confirm", "confirm-hard", "deny"):
        raise ValueError("unsupported infrastructure policy action")
    if rule.get("action") == "deny":
        raise ValueError("infrastructure operation denied by policy")
    rule = {key: value for key, value in rule.items()
            if key in ("action", "reason", "notify_template", "timeout")}
    index = _allowance_index(raw_profiles, raw_policy, command, tool, fields, profile, rule)
    rule["match"] = {"tool": "^run$"}
    rule["inject"] = {"env": env}
    return rule, index, fields, profile, tool
