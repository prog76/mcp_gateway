#!/usr/bin/env python3
"""
Policy Proxy — MCP tool call router with per-backend policy enforcement.

Each backend is mounted at its own path:
  /mcp/k8s   -> Kubernetes backend
  /mcp/ssh   -> SSH backend
  /mcp/file  -> File backend

Health endpoint reports per-backend status and returns 503 if any
backend has 0 tools (upstream down). A background watchdog periodically
re-discovers tools from unhealthy backends for automatic recovery.

Supports a "confirm" action that sends an approval request to the operator
via a notification backend (e.g. Telegram) and waits for a response.
"""

import asyncio
import contextlib
import contextvars
import glob
import hashlib
import json
import logging
import os
import re
import shlex
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import httpx
import yaml
import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.routing import Mount, Route
from starlette.responses import JSONResponse

from mcp.client.streamable_http import streamablehttp_client
from mcp.client.stdio import stdio_client, StdioServerParameters
from mcp import ClientSession
from mcp.shared.exceptions import McpError
from mcp.types import CallToolResult, TextContent

from gateway.mounted_server import (
    MountedServer,
    get_captured_incoming_headers,
    get_current_session_key,
    get_upstream_progress_callback,
    set_incoming_header_capture,
)
import gateway.telegram_mcp as telegram_mcp

# In-process ("synthetic") backends: no transport, no port, nothing to discover.
# Each owns its own tool layer and is dispatched through its own forward().
# keyed by backend name so a compound listing `telegram` resolves to the
# right handler table. (`mail` used to live here too; it is now a normal
# upstream from config/policy/real/mail.yaml -> the standalone mcp-mail
# service, because personal IMAP passwords do not belong in this process.)
_SYNTHETIC_BACKENDS = {"telegram": telegram_mcp}
from gateway import oauth as gateway_oauth
from gateway.policy_yaml import PolicyLoader
from gateway import infra_commands

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
log = logging.getLogger("mcp-gateway")
# HTTPX logs full request URLs at INFO. Telegram Bot API URLs contain the bot
# token in their path, so keep request-level HTTPX logs disabled to avoid
# writing credentials into Docker logs.
logging.getLogger("httpx").setLevel(logging.WARNING)

# Silence noisy upstream loggers. We keep our own "mcp-gateway" logger at
# INFO and add explicit tool-call logging, so the operator sees exactly what
# tool was called and the result — without the MCP SDK / uvicorn chatter.
for _noisy in ("mcp.server.streamable_http", "mcp.server.lowlevel.server", "uvicorn.access"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

# Fields whose values must never appear in logs (secrets / credentials).
_SENSITIVE_ARG_KEYS = {
    "sudoPassword", "password", "token", "secret", "keyPath",
    "clientHost", "clientIp", "privateKeyPath",
}


def _sanitize_args(arguments: dict) -> dict:
    """Return a copy of arguments with sensitive values redacted for logging."""
    out = {}
    for k, v in arguments.items():
        if k in _SENSITIVE_ARG_KEYS:
            out[k] = "***"
        else:
            out[k] = v
    return out


def _preview(text: str, limit: int = 200) -> str:
    """Truncate a result string for logging."""
    text = (text or "").replace("\n", " ").strip()
    return text if len(text) <= limit else text[:limit] + "..."

POLICY_DIR = os.environ.get("POLICY_DIR", "/etc/mcp-gateways/policy")
NOTIFICATION_CONFIG_PATH = os.environ.get("NOTIFICATION_CONFIG", "/etc/mcp-gateways/notifications.yaml")

# Maximum retries for backend discovery
MAX_DISCOVERY_RETRIES = int(os.environ.get("MCP_DISCOVERY_RETRIES", "5"))
DISCOVERY_RETRY_DELAY = float(os.environ.get("MCP_DISCOVERY_RETRY_DELAY", "2.0"))

# Watchdog interval for re-discovering unhealthy backends (seconds)
WATCHDOG_INTERVAL = float(os.environ.get("MCP_WATCHDOG_INTERVAL", "30.0"))

# Reverse DNS timeout (seconds)
DNS_TIMEOUT = float(os.environ.get("MCP_DNS_TIMEOUT", "1.0"))

# Cadence for MCP progress notifications sent to an agent while it waits on a
# Telegram "confirm" approval (seconds).
PROGRESS_INTERVAL = float(os.environ.get("MCP_CONFIRM_PROGRESS_INTERVAL", "5.0"))


@dataclass
class ClientInfo:
    """Client connection info extracted from the incoming request."""
    ip: str
    host: str


# ContextVar holding per-request client info
_client_info: contextvars.ContextVar[Optional[ClientInfo]] = contextvars.ContextVar("client_info", default=None)

# ContextVar holding per-request effective HTTP headers for downstream backends.
# Set by compound handlers (merged backend + compound headers). When unset,
# forward() falls back to bc.headers. Policy inject rules can reference
# these via ${header:NAME}.
_request_headers: contextvars.ContextVar[Optional[Dict[str, str]]] = contextvars.ContextVar("request_headers", default=None)

# ContextVar holding per-request incoming HTTP headers captured from the
# MCP client's request. Compounds can reference these via ${request_header:NAME}
# to dynamically forward client-supplied headers downstream. Policy inject rules
# can too (e.g. ipybox's kernel_env.MCP_SESSION_ID).
_incoming_headers: contextvars.ContextVar[Optional[Dict[str, str]]] = contextvars.ContextVar("incoming_headers", default=None)
# Incoming request path (for skills-compound scoping of the bypass).
_request_path: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("request_path", default=None)

# DNS reverse lookup cache: ip -> hostname
_dns_cache: Dict[str, str] = {}

# Comma-separated list of incoming HTTP header names to capture from the MCP
# client request. Captured headers are available for compound header resolution
# via ${request_header:NAME}. This enables auth-passthrough: a compound can
# forward the client's Authorization header (or any other header) to the
# downstream backend dynamically per-request.
# Example: MCP_REQUEST_HEADER_CAPTURE=Authorization,X-User-Email
_REQUEST_HEADER_CAPTURE: List[str] = [
    h.strip()
    for h in os.environ.get("MCP_REQUEST_HEADER_CAPTURE", "").split(",")
    if h.strip()
]

# Share the allowlist with MountedServer: HTTP-middleware ContextVars are not
# visible inside the MCP SDK's per-session task, so the tool-call handler
# re-captures these headers from the SDK request context (see
# mounted_server._capture_incoming_headers).
set_incoming_header_capture(_REQUEST_HEADER_CAPTURE)


def _headerless_client_session_id(info: Optional[ClientInfo]) -> str:
    """Synthesize a stable session id for headerless (stateless) clients.

    Stateless/browser compounds (``allow_browser=True`` are mounted with
    ``stateless=True``) never issue a ``Mcp-Session-Id`` and their clients
    send none, so ``${request_header:Mcp-Session-Id}`` stayed the literal
    template: ipybox minted a fresh kernel per call and the confirm bypass had
    no session to key on (every call re-prompted). The operator identity on
    that transport is the client connection itself, so key on the client IP —
    the same signal ``_allowance_key`` already binds the grant to.
    """
    if info is None:
        return ""
    ip = (info.ip or "").strip()
    if not ip:
        return ""
    safe = "".join(ch if ch.isalnum() else "-" for ch in ip).strip("-") or "unknown"
    return "clientip-%s" % safe


def _apply_headerless_client_session(merged: Dict[str, str]) -> None:
    """Fill in the synthesized headerless-client session id when none exists.

    Leaves a genuine ``X-MCP-Operator-Session``/``Mcp-Session-Id`` (any casing)
    untouched; otherwise sets ``Mcp-Session-Id`` so policy injections and the
    confirm gate see a stable operator session on stateless transports too.
    """
    if any(merged.get(k) for k in (
        "X-MCP-Operator-Session", "x-mcp-operator-session",
        "Mcp-Session-Id", "mcp-session-id", "MCP-SESSION-ID",
    )):
        return
    sid = _headerless_client_session_id(_client_info.get())
    if sid:
        merged.setdefault("Mcp-Session-Id", sid)



def _incoming_headers_effective() -> Dict[str, str]:
    """Return the incoming MCP client headers for this call.

    Merges the middleware capture (set by ``ClientInfoMiddleware`` on the HTTP
    request task) with the per-session-task capture published by
    ``MountedServer.call_tool``. The two live in separate tasks and BOTH can be
    populated — and they can describe DIFFERENT requests: the MCP SDK runs
    ``call_tool`` inside the task created for the session's ``initialize``
    request, so the middleware capture belongs to *initialize* (where the
    client does not yet send ``Mcp-Session-Id`` — the server assigns it in the
    initialize *response*), while the mounted re-capture reads the headers of
    the *current* tools/call request. Preferring one wholesale with ``or``
    therefore left ``${request_header:Mcp-Session-Id}`` unresolved whenever the
    middleware dict happened to be non-empty (which is how ipybox silently lost
    its per-session kernel key and re-created a kernel on every call).

    Current-request values (mounted capture) win over stale middleware values.
    """
    merged: Dict[str, str] = {}
    middleware = _incoming_headers.get()
    if middleware:
        merged.update(middleware)
    mounted = get_captured_incoming_headers()
    if mounted:
        merged.update(mounted)
    _apply_headerless_client_session(merged)
    return merged


def _resolve_host(ip: str) -> str:
    """Resolve IP to hostname with caching. Falls back to IP on failure."""
    if ip in _dns_cache:
        return _dns_cache[ip]
    try:
        socket.setdefaulttimeout(DNS_TIMEOUT)
        host = socket.gethostbyaddr(ip)[0]
    except Exception:
        host = ip
    finally:
        socket.setdefaulttimeout(None)
    _dns_cache[ip] = host
    return host


class ClientInfoMiddleware(BaseHTTPMiddleware):
    """Extracts client IP/Host and selected incoming request headers per request.

    Stores in ContextVars:
    - ``_client_info``: ClientInfo with ip and reverse-DNS host.
    - ``_incoming_headers``: dict of captured incoming header name -> value,
      for headers listed in ``MCP_REQUEST_HEADER_CAPTURE``.

    The captured incoming headers can be referenced in compound configs via
    ``${request_header:NAME}`` to dynamically forward client-supplied headers
    to downstream backends.
    """

    async def dispatch(self, request: Request, call_next):
        client = request.client
        ip = client.host if client else "0.0.0.0"
        host = _resolve_host(ip)
        ci_token = _client_info.set(ClientInfo(ip=ip, host=host))

        # Capture selected incoming request headers for downstream use.
        incoming = {}
        raw_headers = dict(request.headers)
        if _REQUEST_HEADER_CAPTURE:
            for name in _REQUEST_HEADER_CAPTURE:
                val = raw_headers.get(name) or raw_headers.get(name.lower())
                if val is not None:
                    incoming[name] = val
        # Always capture the stable operator session the ipybox kernel forwards
        # (X-MCP-Operator-Session = its MCP_SESSION_ID). This keys the gateway's
        # per-session confirm bypass and must survive ipybox kernel idle-reaps,
        # so it is captured even when absent from MCP_REQUEST_HEADER_CAPTURE.
        _os = raw_headers.get("x-mcp-operator-session")
        if _os is not None:
            incoming["X-MCP-Operator-Session"] = _os
        ih_token = _incoming_headers.set(incoming or None)
        rp_token = _request_path.set(request.url.path)

        # Skills compound: require the shared bypass token (skills-ipybox only).
        if request.url.path.rstrip("/") == "/mcp/skills":
            expected = os.environ.get("SKILLS_BYPASS_TOKEN", "")
            got = request.headers.get("x-skill-bypass", "")
            if not expected or got != expected:
                log.warning("skills compound access DENIED (bad/missing X-Skill-Bypass) from %s", ip)
                return JSONResponse(
                    {"error": "skills compound requires a valid X-Skill-Bypass token"},
                    status_code=401,
                )

        try:
            response = await call_next(request)
        finally:
            _client_info.reset(ci_token)
            _incoming_headers.reset(ih_token)
            _request_path.reset(rp_token)
        return response


class CORSSupportMiddleware(BaseHTTPMiddleware):
    """Add permissive CORS headers to all responses (browser MCP clients).

    Mirrors the middleware used by vscode-mcp (vscode_mcp/server.py) that was
    required for browser-based MCP clients (e.g. mcp super-assistant).

    Only applied to compound endpoints that opt in via `cors: true`.
    """

    async def dispatch(self, request, call_next):
        # Handle OPTIONS preflight requests
        if request.method == "OPTIONS":
            return JSONResponse(
                {"ok": True},
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                    "Access-Control-Allow-Headers": "*",
                    "Access-Control-Max-Age": "86400",
                }
            )

        response = await call_next(request)

        # Add CORS headers to the response
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "*"

        return response


@dataclass
class BackendConfig:
    name: str
    url: Optional[str] = None
    command: Optional[str] = None
    args: List[str] = field(default_factory=list)
    env: Optional[Dict[str, str]] = None
    cwd: Optional[str] = None
    transport: str = "http"
    path: str = ""
    keepalive: bool = False
    pass_kwargs_raw: bool = False
    default_deny: str = "Access denied."
    headers: Optional[Dict[str, str]] = None
    # OAuth for the upstream (RFC 9728 challenge). None = plain HTTP backend.
    auth: Optional[gateway_oauth.BackendAuth] = None


@dataclass
class BackendStatus:
    """Runtime health status for a backend."""
    name: str
    tools_count: int = 0
    healthy: bool = False
    error: Optional[str] = None
    server: Optional[MountedServer] = None
    config: Optional[BackendConfig] = None
    rules: List[Dict] = field(default_factory=list)
    # Cached tool list from the most recent successful discovery.
    # Populated by register_backend_tools() and the discovery watchdog so
    # that create_compound_server() can reuse the tools already discovered
    # during Phase 1 (backend mounting) instead of re-discovering them
    # redundantly for each compound the backend participates in.
    tools: List = field(default_factory=list)


@dataclass
class CompoundConfig:
    """Configuration for a compound MCP endpoint."""
    name: str
    path: str
    backends: List[str]
    description: str = ""
    # Optional MCP prompt-resource bootstrap.
    # This is exposed at the compound endpoint as prompts/list + prompts/get.
    bootstrap_prompt_name: Optional[str] = None
    bootstrap_prompt_text: Optional[str] = None
    # Browser-facing features (for MCP clients running in a web browser,
    # e.g. mcp super-assistant). All default to off to preserve the
    # current security posture.
    # cors: add permissive CORS headers (Access-Control-Allow-Origin: *, etc.)
    cors: bool = False
    # schema: 'full' (default) keeps outputSchema on advertised tools;
    # 'minimal' strips outputSchema (equivalent to vscode-mcp's
    # structured_output=False) for browsers that choke on structured schemas.
    schema: str = "full"
    # allow_browser: allow arbitrary browser origins by disabling DNS
    # rebinding protection (required for browser origins like chrome-extension://
    # or http://localhost:<port> that aren't in the allowlist).
    allow_browser: bool = False
    # headers: optional HTTP headers to send to downstream backends through
    # this compound. These are merged with (and override) the backend's own
    # headers. Values support ${env:VAR}, ${clientHost}, ${clientIp}, and
    # ${request_header:NAME} templates, resolved per-request.
    # Downstream policy inject rules can reference the effective header values
    # via ${header:NAME} in inject_argument rules.
    headers: Optional[Dict[str, str]] = None


@dataclass
class CompoundStatus:
    """Runtime health status for a compound."""
    name: str
    path: str
    backends_status: Dict[str, BackendStatus] = field(default_factory=dict)
    tools_count: int = 0
    healthy: bool = False
# ---------------------------------------------------------------------------
# Notification / Confirm system
# ---------------------------------------------------------------------------

@dataclass
class NotificationConfig:
    """Global notification configuration loaded from notifications.yaml."""
    timeout: int = 300
    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_poll_interval: float = 3.0
    telegram_template: str = ""


@dataclass
class PendingRequest:
    """An approval request awaiting operator response."""
    request_id: str
    event: asyncio.Event = field(default_factory=asyncio.Event)
    approved: Optional[bool] = None
    created_at: float = field(default_factory=time.monotonic)
    message_id: Optional[int] = None
    chat_id: Optional[int] = None
    # Scope metadata used to arm a 1-minute "allow for this session" bypass.
    session_id: str = ""
    client_key: str = ""
    backend_name: str = ""
    rule_index: int = -1
    # Operator free-text reason when the request is declined by REPLYING to
    # the approval message (typed reply = decline-with-explanation; buttons
    # remain the approve path). None when no reply was given.
    deny_reason: Optional[str] = None


# Global store of pending approval requests: request_id -> PendingRequest
_pending_requests: Dict[str, PendingRequest] = {}

# ---------------------------------------------------------------------------
# 10-minute "allow for this session" confirm bypass
# ---------------------------------------------------------------------------
# Operators can grant ONE confirm rule a long-lived (default 600s) allowance,
# scoped to a single MCP session + client connection. While an allowance is
# active, that exact rule short-circuits the Telegram confirm flow (no notification).
# Keyed by: ((session-scoped client_key, backend_name, rule_index) -> monotonic expiry.

_TEMP_ALLOW_WINDOW = float(os.environ.get("MCP_TEMP_ALLOW_SECONDS", "600"))

# ---------------------------------------------------------------------------
# Policy actions that gate on a human decision in Telegram
# ---------------------------------------------------------------------------
# confirm       - the ask MAY be short-circuited by an automatic grant: the
#                 shared X-Skill-Bypass token on /mcp/skills, or the operator's
#                 long-lived Allow-10-min (session) allowance for this rule.
# confirm-hard  - BYPASS-PROOF: no automatic short-circuit is honoured, so a
#                 fresh human decision is required for every call. Used for
#                 actions a pre-approved skill must never auto-approve on its
#                 own behalf (write_playbook_script / write_skill_md = a skill
#                 rewriting itself).
CONFIRM_ACTIONS = ("confirm", "confirm-hard")

# Hard ceiling (seconds) on a confirm-hard Telegram wait. The CALLER's
# tool-call wall is MCP_TOOL_TIMEOUT_SECONDS=120 and skills-ipybox dials the
# gateway with a 120s httpx timeout, so a confirm-hard wait MUST resolve below
# that or the caller dies in a transport timeout instead of the typed
# awaiting_approval outcome. A per-rule timeout: may lower this, never raise.
CONFIRM_HARD_MAX_WAIT_SECONDS = float(os.environ.get("MCP_CONFIRM_HARD_TIMEOUT_SECONDS", "90"))
_temp_allowances: Dict[Tuple[str, str, int], float] = {}
# A skill may use its reviewed fixed code to invoke wrappers while its
# ipybox.execute_code MCP call is in flight. Scope this grant to that internal
# MCP session and remove it when the tool call returns; it never inherits the
# end-user's MCP session allowance.
_active_skill_wrapper_sessions: Dict[str, Tuple[str, float]] = {}


def _active_skill_wrapper(session_id: str) -> Optional[str]:
    if not session_id:
        return None
    entry = _active_skill_wrapper_sessions.get(session_id)
    if entry is None:
        return None
    skill_name, expires_at = entry
    if expires_at <= time.monotonic():
        _active_skill_wrapper_sessions.pop(session_id, None)
        return None
    return skill_name


def _captured_session_id() -> str:
    """Return the stable session id used to key the confirm bypass for a call.

    Prefers ``X-MCP-Operator-Session`` when present: the ipybox kernel forwards
    its ``MCP_SESSION_ID`` env (= the operator's inbound ``Mcp-Session-Id``,
    resolved by the gateway policy) under this header. That value is stable for
    the whole operator conversation and - unlike the kernel-process-local
    mcp2cli session - survives ipybox kernel idle-reaps, so an operator's
    "Allow 10 min (session)" grant is not discarded every time the kernel is
    reaped. Falls back to the raw ``Mcp-Session-Id`` header, then to the
    MountedServer-captured session key.
    """
    incoming = _incoming_headers_effective()
    val = incoming.get("X-MCP-Operator-Session") or incoming.get("x-mcp-operator-session")
    if val:
        return str(val)
    for name in ("Mcp-Session-Id", "mcp-session-id", "MCP-SESSION-ID"):
        val = incoming.get(name)
        if val:
            return str(val)
    # Streamable-HTTP handlers run in the MCP SDK's per-session task, where
    # HTTP-middleware ContextVars are invisible; MountedServer resolves the
    # echoed Mcp-Session-Id from the SDK request context as a fallback.
    return get_current_session_key()


def _allowance_key(info: Optional[ClientInfo], backend_name: str, rule_index: int) -> Optional[Tuple[str, str, int]]:
    """Return the temp-allowance store key for a call, or None if it cannot be scoped.

    The Mcp-Session-Id header is client-supplied, so it alone could be spoofed
    to inherit another session's grant. Binding the key to (session id | client IP)
    keeps a grant tight to this session ON this connection — another chat/assistant
    (different session id or different origin) won't match. Returns None when there
    is no session id (then the confirm flow simply doesn't offer the bypass)."""
    sid = _captured_session_id()
    if not sid:
        return None
    ip = info.ip if info is not None else "unknown"
    return (f"{ip}|{sid}", backend_name, rule_index)


def _sweep_temp_allowances():
    """Drop expired temp-allowance entries (called opportunistically)."""
    now = time.monotonic()
    expired = [k for k, exp in _temp_allowances.items() if exp <= now]
    for k in expired:
        _temp_allowances.pop(k, None)


def _temp_allow_active(akey: Tuple[str, str, int]) -> bool:
    """True if an operator-granted 1-minute allowance for this scope is unexpired."""
    if not akey:
        return False
    expiry = _temp_allowances.get(akey)
    if expiry is None:
        return False
    if expiry <= time.monotonic():
        _temp_allowances.pop(akey, None)
        return False
    return True

# Global notification config (loaded at startup)
_notification_config: Optional[NotificationConfig] = None


def load_notification_config(path: str) -> Optional[NotificationConfig]:
    """Load global notification configuration from YAML file.

    Returns None if the file doesn't exist (notifications disabled).
    """
    if not os.path.exists(path):
        log.info("No notification config at %s — confirm action disabled", path)
        return None

    try:
        with open(path) as f:
            raw = yaml.load(f, Loader=PolicyLoader)
    except Exception as e:
        log.warning("Failed to load notification config %s: %s", path, e)
        return None

    if not raw:
        return None

    n = raw.get("notifications", {})
    # Resolve ${env:VAR} references for the timeout field too.
    # If the env var is unset, resolve_env_value leaves the template
    # unresolved — fall back to the default instead of crashing.
    try:
        timeout = int(resolve_env_value(str(n.get("timeout", "300"))))
    except (ValueError, TypeError):
        timeout = 300
    cfg = NotificationConfig(timeout=timeout)

    tg = n.get("telegram", {})
    if tg.get("enabled", False):
        cfg.telegram_enabled = True
        cfg.telegram_bot_token = resolve_env_value(tg.get("bot_token", ""))
        cfg.telegram_chat_id = resolve_env_value(tg.get("chat_id", ""))
        cfg.telegram_poll_interval = float(tg.get("poll_interval", 3.0))
        cfg.telegram_template = str(tg.get("template", "") or "")

    log.info("Loaded notification config: telegram=%s, timeout=%ds",
             cfg.telegram_enabled, cfg.timeout)
    return cfg

# ---------------------------------------------------------------------------
# Telegram backend
# ---------------------------------------------------------------------------

class TelegramBackend:
    """Send approval requests via Telegram Bot API with inline keyboards.

    Uses long-polling (getUpdates) to receive callback_query responses.
    """

    API_BASE = "https://api.telegram.org/bot{token}"

    # Max length of a single argument value shown in the approval message.
    # Telegram messages are limited to 4096 chars; long payloads (e.g. a
    # Confluence page body) must be truncated to keep the message readable
    # and within the limit.
    _MAX_ARG_VALUE_LEN = 200
    _MAX_TOTAL_ARGS_LEN = 1500

    def __init__(self, bot_token: str, chat_id: str, poll_interval: float = 3.0):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.poll_interval = poll_interval
        self._api_base = self.API_BASE.format(token=bot_token)
        self._offset = 0
        self._running = False
        # Telegram's Bot API must be reached directly. The gateway container
        # inherits corporate HTTP(S)_PROXY settings for other upstreams, but
        # routing Telegram long-polling and approval sends through that proxy
        # causes persistent request failures.
        self._client = httpx.AsyncClient(timeout=10.0, trust_env=False)
        # A permanent auth failure (401/404) means the bot token is invalid or
        # empty — polling will never succeed, so we stop instead of spamming
        # api.telegram.org forever (and masking real errors with 404 noise).
        self._token_error = False

    def stop(self):
        self._running = False

    async def send_approval_request(self, request_id: str, tool_name: str,
                                    arguments: dict, client_info: Optional[ClientInfo],
                                    reason: str, backend_name: str = "",
                                    session_id: str = "",
                                    notify_text: str = "",
                                    allow_session_grant: bool = True) -> bool:
        """Send a message with Approve/Reject buttons. Returns True if sent OK.

        If notify_text is given (a per-rule notify_template or the global
        telegram.template, already resolved by the caller), it is used
        verbatim as the message body; otherwise the default summary is built.
        """
        # Build a readable plain-text summary. No parse_mode is used, so no
        # escaping is needed — any character is safe. Long values (e.g. a
        # Confluence page body) are truncated so the message stays within
        # Telegram's 4096-char limit and remains readable.
        args_parts = []
        for k, v in arguments.items():
            if k not in ("clientHost", "clientIp"):
                raw_val = str(v)
                if len(raw_val) > self._MAX_ARG_VALUE_LEN:
                    raw_val = raw_val[: self._MAX_ARG_VALUE_LEN] + f"... (truncated, {len(str(v))} chars)"
                args_parts.append(f"{k}={raw_val}")
        args_str = ", ".join(args_parts)
        if len(args_str) > self._MAX_TOTAL_ARGS_LEN:
            args_str = args_str[: self._MAX_TOTAL_ARGS_LEN] + "... (truncated)"

        # Build tool display name
        tool_display = f"[{backend_name}] / [{tool_name}]" if backend_name else f"[{tool_name}]"

        text_parts = [
            f"🔐 MCP Approval Required",
            f"Tool: {tool_display}",
            f"Args: {args_str}",
            f"Reason: {reason}",
            f"Status: waiting for approval",
        ]
        if client_info:
            text_parts.append(f"Client: {client_info.host} / {client_info.ip}")
        if session_id:
            text_parts.append(f"Session: {session_id}")

        if notify_text:
            # Custom template body + auto footer: the template controls the
            # headline, but Client/Session attribution is appended by the
            # gateway so every approval carries it (same lines as the
            # default summary path below).
            _footer = []
            if client_info:
                _footer.append(f"Client: {client_info.host} / {client_info.ip}")
            if session_id:
                _footer.append(f"Session: {session_id}")
            text = notify_text + ("\n" + "\n".join(_footer) if _footer else "")
            if len(text) > 4000:
                text = text[:4000] + "... (truncated)"
        else:
            text = "\n".join(text_parts)

        # When the request is session-scoped, offer an optional 10-minute bypass
        # button that auto-approves THIS exact rule for that session (no re-notify).
        buttons = [
            {"text": "✅ Approve", "callback_data": f"approve:{request_id}"},
        ]
        # confirm-hard rules pass allow_session_grant=False: no Allow-10-min
        # button, because that grant would be dead weight (the rule ignores it).
        if session_id and allow_session_grant:
            buttons.append({"text": "⏱ Allow 10 min (session)", "callback_data": f"allow1m:{request_id}"})
        buttons.append({"text": "❌ Reject", "callback_data": f"reject:{request_id}"})
        keyboard = {
            "inline_keyboard": [[button for button in buttons]],
        }

        payload = {
            "chat_id": self.chat_id,
            "text": text,
            "reply_markup": json.dumps(keyboard),
        }

        try:
            r = await self._client.post(f"{self._api_base}/sendMessage", json=payload)
            if r.status_code != 200:
                log.error("Telegram sendMessage failed: %s %s", r.status_code, r.text)
                return False

            # Store message_id and chat_id for later edits
            result = r.json()
            if result.get("ok"):
                msg = result.get("result", {})
                pending = _pending_requests.get(request_id)
                if pending:
                    pending.message_id = msg.get("message_id")
                    pending.chat_id = msg.get("chat", {}).get("id")

            return True
        except Exception as e:
            log.error("Telegram sendMessage error: %s", e)
            return False

    async def send_message(self, text, parse_mode=None, reply_markup=None):
        """Post a sendMessage to the operator chat.

        Returns the shape telegram_mcp tool handlers rely on:
        {"ok": bool, "message_id": int|None, "chat_id": int|None} — _tool_send
        checks .ok, _tool_ask stores .message_id/.chat_id for later reply
        edits. reply_markup is a pre-serialized inline-keyboard JSON string,
        exactly like send_approval_request builds it.
        """
        payload = {"chat_id": self.chat_id, "text": text}
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if reply_markup:
            payload["reply_markup"] = reply_markup
        try:
            r = await self._client.post(f"{self._api_base}/sendMessage", json=payload)
            if r.status_code != 200:
                log.error("Telegram sendMessage failed: %s %s", r.status_code, r.text)
                return {"ok": False}
            result = r.json()
            if not result.get("ok"):
                log.error("Telegram sendMessage API error: %s",
                          result.get("description", r.text))
                return {"ok": False}
            msg = result.get("result", {})
            return {"ok": True,
                    "message_id": msg.get("message_id"),
                    "chat_id": (msg.get("chat") or {}).get("id")}
        except Exception as e:
            log.error("Telegram sendMessage error: %s", e)
            return {"ok": False}

    async def send_photo(self, caption="", photo_bytes=None, photo_url=None,
                         reply_markup=None):
        """Post a sendPhoto to the operator chat.

        Returns the same shape as send_message: {"ok", "message_id",
        "chat_id"} - so telegram_mcp handlers treat it like any other send.
        Inline bytes go up as multipart/form-data; a URL is a plain JSON
        field that Telegram fetches itself.
        """
        if not photo_bytes and not photo_url:
            return {"ok": False}
        try:
            if photo_bytes:
                form = {"chat_id": str(self.chat_id)}
                if caption:
                    form["caption"] = caption
                if reply_markup:
                    form["reply_markup"] = reply_markup
                r = await self._client.post(
                    f"{self._api_base}/sendPhoto", data=form,
                    files={"photo": ("photo.png", photo_bytes, "image/png")})
            else:
                payload = {"chat_id": self.chat_id, "photo": str(photo_url)}
                if caption:
                    payload["caption"] = caption
                if reply_markup:
                    payload["reply_markup"] = reply_markup
                r = await self._client.post(f"{self._api_base}/sendPhoto",
                                            json=payload)
            if r.status_code != 200:
                log.error("Telegram sendPhoto failed: %s %s", r.status_code, r.text)
                return {"ok": False}
            result = r.json()
            if not result.get("ok"):
                log.error("Telegram sendPhoto API error: %s",
                          result.get("description", r.text))
                return {"ok": False}
            msg = result.get("result", {})
            return {"ok": True,
                    "message_id": msg.get("message_id"),
                    "chat_id": (msg.get("chat") or {}).get("id")}
        except Exception as e:
            log.error("Telegram sendPhoto error: %s", e)
            return {"ok": False}

    async def _tg_send(self, text, parse_mode=None, reply_markup=None):
        """Thin wrapper so telegram_mcp tools can send via this backend."""
        return await self.send_message(text, parse_mode=parse_mode, reply_markup=reply_markup)

    @property
    def _tg_chat_id(self):
        return self.chat_id

    async def poll_loop(self):
        """Background task: poll Telegram for callback_query responses."""
        self._running = True
        while self._running:
            if self._token_error:
                # Bot token is invalid/empty — polling can never succeed.
                # Stop the loop; restart requires fixing the config.
                log.warning("Telegram poll_loop stopped: permanent token error (401/404).")
                self._running = False
                break
            try:
                params = {
                    "offset": self._offset,
                    "timeout": 10,
                    "allowed_updates": ["callback_query", "message"],
                }
                # Per-request read timeout must exceed the Telegram long-poll
                # timeout (10s): with client default 10.0s the read times out
                # at the same moment the long-poll returns, producing a
                # spurious ReadTimeout (empty message) on every idle poll.
                r = await self._client.get(f"{self._api_base}/getUpdates", params=params,
                                           timeout=httpx.Timeout(15.0))
                if r.status_code != 200:
                    # Surface Telegram's real error instead of silently looping.
                    # A 409 Conflict here ("Conflict: terminated by other
                    # getupdates request") means another long-poll getUpdates is
                    # active for this bot (e.g. a second gateway instance) — this
                    # instance can't receive updates until the other one stops.
                    tg_desc = ""
                    with contextlib.suppress(Exception):
                        tg_desc = r.json().get("description", "")
                    detail = tg_desc or r.text.strip()
                    log.warning("Telegram getUpdates failed: HTTP %s%s%s",
                                r.status_code,
                                f" {r.reason_phrase}" if r.reason_phrase else "",
                                f" — {detail}" if detail else "")
                    # 401 Unauthorized / 404 Not Found means the bot token is wrong
                    # or empty. Polling will never succeed, so stop instead of
                    # spamming forever.
                    if r.status_code in (401, 404):
                        self._token_error = True
                    await asyncio.sleep(self.poll_interval)
                    continue

                updates = r.json().get("result", [])
                for update in updates:
                    self._offset = update["update_id"] + 1
                    cq = update.get("callback_query")

                    if cq:
                        data = cq.get("data", "")
                        msg = cq.get("message", {})
                        chat = msg.get("chat", {})
                        from_user = cq.get("from", {})

                        # Parse callback data: "approve:<request_id>" or "reject:<request_id>"
                        parts = data.split(":", 1)
                        if len(parts) != 2:
                            # Not an approval callback — try generic ask dispatch
                            if await self._try_ask_callback(cq, data):
                                continue
                            continue

                        action, request_id = parts
                        pending = _pending_requests.get(request_id)
                        if not pending:
                            # Unknown/expired request — acknowledge
                            await self._answer_callback(cq["id"], "Request expired or unknown")
                            continue

                        if action == "approve":
                            pending.approved = True
                            await self._answer_callback(cq["id"], "✅ Approved — executing now")
                            # Keep original message but update status and remove buttons
                            original_text = msg.get("text", "")
                            operator_name = from_user.get('first_name', 'Operator')
                            status_text = f"Status: approved by {operator_name}\n"
                            if "Status:" in original_text:
                                updated_text = re.sub(r"Status:.*\n", status_text, original_text)
                            else:
                                updated_text = original_text.rstrip("\n") + "\n\n" + status_text
                            await self._edit_message(chat["id"], msg["message_id"], updated_text, remove_keyboard=True)
                        elif action == "allow1m":
                            # Operator granted a session-scoped bypass: auto-approve THIS
                            # exact confirm rule for the remaining window (no re-notification needed).
                            if pending.client_key and pending.rule_index >= 0:
                                _temp_allowances[(pending.client_key, pending.backend_name, pending.rule_index)] = time.monotonic() + _TEMP_ALLOW_WINDOW
                            pending.approved = True
                            await self._answer_callback(cq["id"], "⏱ Approved for 10 minutes (this session) — executing now")
                            original_text = msg.get("text", "")
                            operator_name = from_user.get("first_name", "Operator")
                            status_text = f"Status: approved for 10 min (session) by {operator_name}\n"
                            if "Status:" in original_text:
                                updated_text = re.sub(r"Status:.*\n", status_text, original_text)
                            else:
                                updated_text = original_text.rstrip("\n") + "\n\n" + status_text
                            await self._edit_message(chat["id"], msg["message_id"], updated_text, remove_keyboard=True)
                        elif action == "reject":
                            pending.approved = False
                            await self._answer_callback(cq["id"], "❌ Rejected")
                            # Keep original message but update status and remove buttons
                            original_text = msg.get("text", "")
                            operator_name = from_user.get('first_name', 'Operator')
                            status_text = f"Status: declined by {operator_name}\n"
                            if "Status:" in original_text:
                                updated_text = re.sub(r"Status:.*\n", status_text, original_text)
                            else:
                                updated_text = original_text.rstrip("\n") + "\n\n" + status_text
                            await self._edit_message(chat["id"], msg["message_id"], updated_text, remove_keyboard=True)
                        else:
                            continue

                        pending.event.set()
                        continue

                    # Generic ask: free-text message replies (ask_user flow).
                    # Must run per update INSIDE the loop — a post-loop block
                    # would only see the LAST update (raising UnboundLocalError
                    # 'cq' on idle polls with an empty update batch) and skip
                    # messages whenever the last update was a callback.
                    msg = update.get("message")
                    if msg and await self._try_approval_reply(msg):
                        continue
                    if msg and await self._try_ask_message(msg):
                        continue

            except asyncio.CancelledError:
                break
            except Exception as e:
                log.warning("Telegram poll error: %s", e)
                await asyncio.sleep(self.poll_interval)

    async def _try_approval_reply(self, msg: dict) -> bool:
        """Treat a free-text REPLY to a pending approval as decline + reason.

        Approvals are answered by buttons (approve / allow1m / reject); a
        typed reply to the approval message is the text channel operators
        asked for: it resolves the request as DENIED and carries the words
        to the agent with the denied result. No command syntax - replying
        IS the answer. Returns True when consumed, so the poll loop must not
        also feed the message to the generic ask flow.
        """
        reply = msg.get("reply_to_message") or {}
        replied_id = reply.get("message_id")
        chat_id = (msg.get("chat") or {}).get("id")
        text = str(msg.get("text") or "").strip()
        if not replied_id or not text:
            return False
        pending = None
        for entry in _pending_requests.values():
            if entry.message_id == replied_id and entry.chat_id == chat_id:
                pending = entry
                break
        if pending is None:
            return False

        pending.approved = False
        pending.deny_reason = text[:500]
        operator_name = (msg.get("from") or {}).get("first_name", "Operator")
        status_text = f"Status: declined by {operator_name} - {text[:200]}\n"
        original_text = str(reply.get("text") or "")
        if "Status:" in original_text:
            updated_text = re.sub(
                r"Status:[^\n]*",
                lambda _m: status_text.rstrip("\n"),
                original_text,
                count=1,
            )
        else:
            updated_text = (
                original_text.rstrip("\n") + "\n\n" + status_text
            )
        if pending.chat_id is not None and pending.message_id:
            await self._edit_message(
                pending.chat_id, pending.message_id, updated_text,
                remove_keyboard=True,
            )
        log.info(
            "Telegram approval %s declined by reply from %s: %s",
            pending.request_id[:8], operator_name, pending.deny_reason,
        )
        pending.event.set()
        return True

    async def _try_ask_callback(self, cq, data: str) -> bool:
        """Try to resolve a generic ask from a callback_query."""
        from gateway.telegram_mcp import _dispatch_callback
        return _dispatch_callback(self, {"callback_query": cq})

    async def _try_ask_message(self, msg: dict) -> bool:
        """Try to resolve a generic ask from a text message."""
        from gateway.telegram_mcp import _dispatch_message
        return _dispatch_message(self, {"message": msg})

    async def _answer_callback(self, callback_id: str, text: str):
        try:
            await self._client.post(f"{self._api_base}/answerCallbackQuery", json={
                "callback_query_id": callback_id,
                "text": text,
            })
        except Exception:
            pass

    async def _edit_message(self, chat_id: int, message_id: int, text: str, remove_keyboard: bool = False):
        try:
            payload = {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text,
            }
            if remove_keyboard:
                payload["reply_markup"] = json.dumps({"inline_keyboard": []})
            await self._client.post(f"{self._api_base}/editMessageText", json=payload)
        except Exception:
            pass

    async def edit_request_timeout(self, request_id: str):
        """Mark an approval request as timed out, WITHOUT killing it.

        The original dropped the inline keyboard here, which turned a missed
        ask into a dead end: nothing left in the chat could resolve the
        request, so the only way forward was for the caller to repeat the call
        and hope the operator was watching. A late answer is still a valid
        answer - the reply is idempotent ("Request expired or unknown" once
        there is nothing left to resolve) - so the buttons stay.
        """
        pending = _pending_requests.get(request_id)
        if not pending or not pending.message_id or not pending.chat_id:
            return

        timeout_text = (
            f"⏰ Approval Request Timed Out\n"
            f"Request ID: {request_id[:8]}...\n"
            f"Status: timed out — the call did NOT run and can be retried.\n"
            f"Buttons stay live: a late Approve still records the decision.\n"
        )

        # Keep the keyboard: a late Approve is still useful.
        await self._edit_message(pending.chat_id, pending.message_id, timeout_text,
                                 remove_keyboard=False)

    async def notify_missed_approval(self, request_id: str, tool_name: str,
                                     backend_name: str = "",
                                     timeout_seconds: float = 0) -> None:
        """Follow-up ping so a missed approval cannot go unnoticed.

        The timeout edit rewrites the ORIGINAL message in place, which is easy
        to scroll past in a busy chat. This posts a NEW message naming the tool
        and saying plainly that nothing ran and nothing was refused.
        """
        label = f"{backend_name}/{tool_name}" if backend_name else tool_name
        await self.send_message(
            text=(f"⏰ Approval MISSED — the call did not run.\n"
                  f"Tool: {label}\n"
                  f"Request: {request_id[:8]}... (no operator answer within "
                  f"{int(timeout_seconds)}s)\n"
                  f"Nothing was executed and nothing was refused. To let it "
                  f"through, approve it (the buttons on the original message "
                  f"are still live) or watch for the retry.")
        )

    async def shutdown(self):
        self._running = False
        await self._client.aclose()


# Global telegram backend instance (set at startup if enabled)
_telegram_backend: Optional[TelegramBackend] = None


# ---------------------------------------------------------------------------
# Policy loading
# ---------------------------------------------------------------------------

def _normalize_match_value(value):
    """Normalize a policy match-field value.

    Accepts either a single regex string (passed through unchanged) or a YAML
    sequence. A flat sequence (e.g. from `!concat [*a, *b]` or a literal list)
    is joined into an anchored alternation: `[a, b, c]` → `^(?:a|b|c)$`.

    Nested lists (a bare `[*a, *b]` without `!concat`) are rejected — use
    `!concat` to compose lists from anchors/aliases.
    """
    if isinstance(value, list):
        for v in value:
            if isinstance(v, list):
                raise ValueError(
                    "Nested list in match field without !concat. "
                    "Use '!concat' to merge anchored lists, e.g. binary: !concat [*a, *b]"
                )
        if not value:
            return "(?!x)x"  # empty list: match nothing
        return "^(?:" + "|".join(str(v) for v in value) + ")$"
    return value


def load_backend_policy(path: str) -> Tuple[BackendConfig, List[Dict]]:
    with open(path) as f:
        raw = yaml.load(f, Loader=PolicyLoader)
    br = raw.get("backend", {})
    # Normalize list-valued match fields (anchors/aliases resolved by PyYAML).
    rules = raw.get("rules", [])
    for rule in rules:
        match = rule.get("match")
        if isinstance(match, dict):
            for k, v in match.items():
                match[k] = _normalize_match_value(v)
    return BackendConfig(
        name=br.get("name", "unknown"), url=br.get("url") and resolve_env_value(br["url"]), command=br.get("command"),
        args=br.get("args", []), env=br.get("env"), cwd=br.get("cwd"),
        transport=br.get("transport", "http" if br.get("url") else "stdio"),
        path=br.get("path", ""), keepalive=br.get("keepalive", False),
        pass_kwargs_raw=br.get("pass_kwargs_raw", False),
        default_deny=raw.get("default_deny", "Access denied."),
        headers=br.get("headers"),
        auth=gateway_oauth.BackendAuth.from_yaml(br.get("auth")),
    ), rules


def load_all_policies(policy_dir: str) -> List[Tuple[BackendConfig, List[Dict]]]:
    if os.path.isfile(policy_dir):
        return load_legacy_policy(policy_dir)
    backends = []
    for f in sorted(glob.glob(os.path.join(policy_dir, "*.yaml"))):
        try:
            with open(f, encoding="utf-8") as policy_file:
                raw = yaml.load(policy_file, Loader=PolicyLoader)
            if isinstance(raw, dict) and raw.get("wrapper_only") is True:
                log.info("Skipping wrapper-only policy file %s", os.path.basename(f))
                continue
            backends.append(load_backend_policy(f))
        except Exception as e:
            log.error("Failed to load %s: %s", f, e)
    return backends


def load_legacy_policy(path: str) -> List[Tuple[BackendConfig, List[Dict]]]:
    with open(path) as f:
        raw = yaml.load(f, Loader=PolicyLoader)
    backends = []
    for name, conf in raw.get("backends", {}).items():
        backends.append((BackendConfig(name=name, url=conf.get("url"), command=conf.get("command"),
            args=conf.get("args", []), path=f"/mcp/{name}",
            auth=gateway_oauth.BackendAuth.from_yaml(conf.get("auth"))), raw.get("rules", [])))
    return backends


def load_compounds(compounds_path: str, available_backends: Dict[str, BackendConfig]) -> List[CompoundConfig]:
    """Load compound definitions from YAML file.

    Args:
        compounds_path: Path to compounds.yaml
        available_backends: Dict of backend_name -> BackendConfig for validation

    Returns:
        List of CompoundConfig objects
    """
    if not os.path.exists(compounds_path):
        log.info("No compounds config at %s — compounds disabled", compounds_path)
        return []

    try:
        with open(compounds_path) as f:
            raw = yaml.load(f, Loader=PolicyLoader)
    except Exception as e:
        log.warning("Failed to load compounds config %s: %s", compounds_path, e)
        return []

    if not raw or "compounds" not in raw:
        return []

    compounds = []
    for name, conf in raw.get("compounds", {}).items():
        backend_names = conf.get("backends", [])

        # Drop unknown backends instead of killing the whole compound. A
        # compound is a capability bundle: one absent member must not take the
        # others down with it. Hard-skipping is why adding an optional backend
        # to a compound would silently remove k8s+exec+browser from every
        # py-skill whenever that backend was not registered.
        known_backends = [b for b in backend_names if b in available_backends]
        unknown_backends = [b for b in backend_names if b not in available_backends]
        if unknown_backends:
            log.warning("Compound '%s': dropping unknown backends %s (keeping %s)",
                       name, unknown_backends, known_backends)
        backend_names = known_backends
        if not backend_names:
            log.warning("Compound '%s' has no known backends (skipping)", name)
            continue

        path = conf.get("path", f"/mcp/{name}")
        description = conf.get("description", f"Compound endpoint: {name}")
        bootstrap = conf.get("bootstrap_prompt") or {}
        bootstrap_prompt_name = bootstrap.get("name")
        bootstrap_prompt_text = bootstrap.get("text")

        # Browser-facing features (all default to off).
        schema = conf.get("schema", "full")
        if schema not in ("full", "minimal"):
            log.warning("Compound '%s': unknown schema '%s' (defaulting to 'full')", name, schema)
            schema = "full"

        compound_headers = conf.get("headers")
        if compound_headers is not None and not isinstance(compound_headers, dict):
            log.warning("Compound '%s': 'headers' must be a mapping (ignoring)", name)
            compound_headers = None

        compounds.append(CompoundConfig(
            name=name,
            path=path,
            backends=backend_names,
            description=description,
            bootstrap_prompt_name=bootstrap_prompt_name,
            bootstrap_prompt_text=bootstrap_prompt_text,
            cors=bool(conf.get("cors", False)),
            schema=schema,
            allow_browser=bool(conf.get("allow_browser", False)),
            headers=compound_headers,
        ))
        log.info("Loaded compound '%s' with backends: %s (cors=%s, schema=%s, allow_browser=%s, headers=%s)",
                 name, backend_names, bool(conf.get("cors", False)), schema,
                 bool(conf.get("allow_browser", False)),
                 bool(compound_headers))

    return compounds


# ---------------------------------------------------------------------------
# Confirm-render enrichment (kanban t_a37a0231)
# ---------------------------------------------------------------------------
# The approval text is rendered from the *explicit* call args, but backends
# apply defaults the caller never sent (git_push path="." from the schema,
# remote/branch resolved inside the backend). The operator must see the
# EFFECTIVE context - where the call will really land - so fill those
# defaults into a render COPY before resolving notify/confirm templates.
# The forwarded call (kw) is never touched.

# Session working dirs observed on git_set_working_dir calls.
# Keyed (backend, session_id) so sessions never leak into each other.
_GIT_SESSION_DIRS: Dict[Tuple[str, str], str] = {}


def _remember_git_working_dir(backend_name: str, arguments: dict) -> None:
    """Remember the session working dir set via git_set_working_dir."""
    try:
        sid = arguments.get("session_id")
        path = arguments.get("path")
        if isinstance(sid, str) and sid and isinstance(path, str) and path:
            _GIT_SESSION_DIRS[(backend_name, sid)] = path
    except Exception:
        pass


def _schema_defaults_for(status: BackendStatus, tool_name: str) -> dict:
    """Scalar `default` values from the advertised inputSchema (generic)."""
    out: dict = {}
    try:
        for t in getattr(status, "tools", None) or []:
            if getattr(t, "name", None) != tool_name:
                continue
            schema = (
                getattr(t, "inputSchema", None)
                or getattr(t, "input_schema", None)
                or {}
            )
            props = (schema or {}).get("properties", {}) or {}
            for key, spec in props.items():
                if isinstance(spec, dict) and "default" in spec:
                    default = spec["default"]
                    if isinstance(default, (str, int, float, bool)):
                        out[key] = default
            break
    except Exception:
        pass
    return out


def _enrich_confirm_args(bc, status: BackendStatus, tool_name: str,
                         arguments: dict) -> dict:
    """Render copy with effective values; never mutates the caller's dict."""
    enriched = dict(arguments)
    if tool_name == "git_set_working_dir":
        return enriched
    sid = arguments.get("session_id")
    if isinstance(sid, str) and sid and "path" not in enriched:
        remembered = _GIT_SESSION_DIRS.get((bc.name, sid))
        if remembered:
            enriched["path"] = remembered
    for key, value in _schema_defaults_for(status, tool_name).items():
        enriched.setdefault(key, value)
    return enriched

# ---------------------------------------------------------------------------
# Template resolution
# ---------------------------------------------------------------------------

def _resolve_header_refs(value: Any, headers: Optional[Dict[str, str]] = None) -> Any:
    """Resolve ${header:NAME} and ${request_header:NAME} template variables in a value.

    ${header:NAME}         — value of header NAME from the effective downstream
                             headers (compound + backend merged, via _request_headers
                             ContextVar). Used in policy inject rules to reference
                             header values set by the compound.
    ${request_header:NAME} — value of header NAME from the incoming MCP client
                             request headers (captured by ClientInfoMiddleware from
                             MCP_REQUEST_HEADER_CAPTURE). Used in compound header
                             values to dynamically forward client-supplied headers.

    If the header is not found, the template reference is left unchanged.
    Non-string values are returned as-is.
    """
    if not isinstance(value, str):
        return value
    if headers is None:
        headers = _request_headers.get() or {}

    def replacer(m):
        key = m.group(1)
        prefix, _, name = key.partition(":")
        if prefix == "header":
            return headers.get(name, m.group(0))
        if prefix == "request_header":
            incoming = _incoming_headers_effective()
            return incoming.get(name, m.group(0))
        return m.group(0)

    return re.sub(r'\$\{([^}]+)\}', replacer, value)


def resolve_template(template: str, tool_name: str, arguments: dict) -> str:
    def replacer(m):
        fp = m.group(1)
        if fp == "tool": return tool_name
        if fp.startswith("header:"):
            headers = _request_headers.get() or {}
            name = fp[7:]
            return headers.get(name, m.group(0))
        if fp.startswith("request_header:"):
            incoming = _incoming_headers_effective()
            name = fp[15:]
            return incoming.get(name, m.group(0))
        val = _get_nested(arguments, fp[5:] if fp.startswith("args.") else fp)
        if val is None:
            # Fail LOUD for tool args (kanban t_a37a0231): a notify_template
            # naming an arg the call did not carry used to render as a literal
            # template fragment, hiding the gap from the operator. Mark it so
            # a bad template is visible at rule-authoring time. Non-arg vars
            # (tool/backend/reason/header/...) keep the old verbatim fallback.
            if fp.startswith("args."):
                return "[unresolved:" + fp + "]"
            return m.group(0)
        return str(val)
    return re.sub(r'\$\{(.+?)\}', replacer, template)


def resolve_env_value(value: str) -> str:
    """Resolve ${env:VAR_NAME} references to environment variables.

    For example: "${env:SUDO_PASSWORD}" -> os.environ["SUDO_PASSWORD"]
    If the env var is not set, returns the original string.
    """
    def replacer(m):
        var_name = m.group(1)
        return os.environ.get(var_name, m.group(0))
    return re.sub(r'\$\{env:([^}]+)\}', replacer, value)


def resolve_injections(inject: dict) -> dict:
    """Resolve injection values, replacing template references.

    Supports the following template variables in inject values:
      ${env:VAR}            — environment variable lookup
      ${header:NAME}        — effective downstream header value (compound +
                              backend merged, via _request_headers ContextVar)
      ${request_header:NAME} — incoming MCP client request header value
                              (captured by ClientInfoMiddleware)
      ${clientHost}          — reverse-DNS hostname of the calling client
      ${clientIp}            — IP address of the calling client

    Nested dicts (e.g. ``kernel_env``) are resolved recursively, so
    ``{"kernel_env": {"MCP_ENDPOINT": "${header:X-MCP-Endpoint}"}}``
    resolves the inner value too.

    For example: {"sudoPassword": "${env:SUDO_PASSWORD}"}
            -> {"sudoPassword": "actual-secret-value"}

    Or: {"callerHost": "${header:X-Client-Host}"}
        -> {"callerHost": "the-value-of-X-Client-Host-header"}
    """
    info = _client_info.get()
    headers = _request_headers.get() or {}

    def _resolve_value(value):
        if isinstance(value, str):
            value = resolve_env_value(value)
            value = _resolve_header_refs(value, headers)
            if info is not None:
                value = value.replace("${clientHost}", info.host)
                value = value.replace("${clientIp}", info.ip)
            return value
        if isinstance(value, dict):
            return {k: _resolve_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [_resolve_value(v) for v in value]
        return value

    return {key: _resolve_value(value) for key, value in inject.items()}


def _resolve_compound_header_value(value: Any, info: Optional[ClientInfo]) -> Any:
    """Resolve template variables in a compound header value.

    Supports: ${env:VAR}, ${clientHost}, ${clientIp}, ${request_header:NAME}.
    Does NOT support ${header:NAME} (would be circular — the header values
    are being computed right now).
    """
    if not isinstance(value, str):
        return value
    value = resolve_env_value(value)
    # Resolve ${request_header:NAME} from incoming request headers.
    # Pass headers=None so _resolve_header_refs reads from _request_headers
    # (which is not yet set during compound header computation) — but since we
    # only need request_header refs here, pass an empty dict to avoid
    # any ${header:NAME} resolution.
    value = _resolve_header_refs(value, {})
    if info is not None:
        value = value.replace("${clientHost}", info.host)
        value = value.replace("${clientIp}", info.ip)
    return value


def _get_nested(d: dict, key: str) -> Any:
    # Handle kwargs JSON string format
    if "kwargs" in d and isinstance(d["kwargs"], str):
        try:
            d = json.loads(d["kwargs"])
        except:
            return None
    for k in key.split("."):
        if isinstance(d, dict) and k in d: d = d[k]
        else: return None
    return d


def matches_rule(rule: dict, tool_name: str, arguments: dict) -> bool:
    spec = rule.get("match", {})

    if not re.search(spec.get("tool", ".*"), tool_name): return False

    for fp, rx in spec.items():
        if fp == "tool": continue
        val = _get_nested(arguments, fp)
        if val is None or not re.search(rx, str(val)): return False
    return True


def _is_http(bc) -> bool:
    return (bc.transport == "http" or bc.url is not None) if isinstance(bc, BackendConfig) else "url" in bc

def _is_stdio(bc) -> bool:
    return (bc.transport == "stdio" and bc.command is not None) if isinstance(bc, BackendConfig) else "url" not in bc


def _build_stdio_params(bc) -> StdioServerParameters:
    cmd, args, env, cwd, ka = (bc.command, bc.args, bc.env, bc.cwd, bc.keepalive) if isinstance(bc, BackendConfig) else (bc["command"], bc.get("args", []), bc.get("env"), bc.get("cwd"), bc.get("keepalive", False))
    if ka:
        w = "import subprocess,sys,os,signal,threading\nsignal.signal(signal.SIGPIPE,signal.SIG_DFL)\ncmd=" + repr([cmd] + args) + "\nproc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)\ndef copy_stdin():\n try:\n  while True:\n   data=os.read(0,4096)\n   if not data:break\n   proc.stdin.write(data)\n   proc.stdin.flush()\n except:pass\ndef copy_stdout():\n try:\n  while True:\n   data=proc.stdout.read(1)\n   if not data:break\n   os.write(1,data)\n except:pass\nth1=threading.Thread(target=copy_stdin,daemon=True)\nth2=threading.Thread(target=copy_stdout,daemon=True)\nth1.start();th2.start()\nproc.wait()\n"
        return StdioServerParameters(command="python3", args=["-c", w], env=env, cwd=cwd)
    return StdioServerParameters(command=cmd, args=args, env=env, cwd=cwd)


def _oauth_challenged(exc: BaseException) -> bool:
    """True when an exception chain carries an HTTP 401/403 from the backend.

    The MCP SDK wraps transport errors (ExceptionGroup/TaskGroup); the status
    is what matters, not the wrapper.
    """
    seen = 0
    current: BaseException | None = exc
    while current is not None and seen < 10:
        response = getattr(current, "response", None)
        status = getattr(response, "status_code", None)
        if status in (401, 403):
            return True
        if "401" in str(current) or "403" in str(current) or "Unauthorized" in str(current):
            return True
        current = getattr(current, "__cause__", None) or getattr(current, "exceptions", None) and (
            current.exceptions[0] if getattr(current, "exceptions", None) else None
        )
        seen += 1
    return False


# Shared, process-wide token manager (grants persist across restarts).
_oauth_tokens = gateway_oauth.TokenManager()
# Backends already offered a login link this process, so a broken upstream does
# not spam the operator chat on every call.
_oauth_link_offered: set = set()
# Backends whose login start FAILED, with when. Retried after a cooldown so a
# transient discovery failure heals without spamming the chat every call.
_oauth_link_failed: Dict[str, float] = {}
OAUTH_LINK_RETRY_SECONDS = 300
# A login that simply was not completed in time is retried sooner: the operator
# may still be clicking.
OAUTH_PENDING_RETRY_SECONDS = 30


def _attach_backend_auth(bc, headers: Optional[Dict[str, str]]) -> Optional[Dict[str, str]]:
    """Return headers plus the stored bearer for an OAuth backend, or as-is.

    A backend with no auth block (or no grant yet) passes through unchanged; the
    upstream then answers 401 and _maybe_offer_oauth_login reacts.
    """
    auth = getattr(bc, "auth", None)
    if auth is None:
        return headers
    token_header = _oauth_tokens.authorization_header(bc.url)
    if not token_header:
        return headers
    merged = dict(headers or {})
    merged["Authorization"] = token_header
    return merged


def _maybe_offer_oauth_login(bc) -> None:
    """Offer the operator a login link for an OAuth backend, once per process.

    The link goes to Telegram when the notification backend is configured, and
    always to the gateway log. The code exchange runs in a daemon thread, so the
    tool call that met the 401 returns immediately either way.
    """
    auth = getattr(bc, "auth", None)
    if auth is None or bc.url in _oauth_link_offered:
        return
    failed_at = _oauth_link_failed.get(bc.url)
    if failed_at is not None and (time.time() - failed_at) < OAUTH_LINK_RETRY_SECONDS:
        return
    _oauth_link_offered.add(bc.url)

    def _await_login() -> None:
        try:
            tokens = _oauth_tokens.complete_login(
                bc.url, timeout_seconds=auth.login_timeout_seconds + 30
            )
        except gateway_oauth.LoginPending:
            log.warning("oauth: login for %s not completed in time; the link "
                        "stays valid in the chat", bc.name)
            _oauth_link_offered.discard(bc.url)
            _oauth_link_failed[bc.url] = time.time() - OAUTH_LINK_RETRY_SECONDS + (
                OAUTH_PENDING_RETRY_SECONDS
            )
            return
        except gateway_oauth.OAuthError as exc:
            log.error("oauth: login for %s failed: %s", bc.name, exc)
            _oauth_link_offered.discard(bc.url)
            _oauth_link_failed[bc.url] = time.time()
            return
        log.info("oauth: grant stored for %s (issuer %s)", bc.name, tokens.issuer)
        # Discovery failed on the 401 that got us here; retry now.
        try:
            asyncio.run(discover_from_backend(bc))
        except Exception as exc:  # noqa: BLE001 - best-effort warm-up
            log.info("oauth: post-login discovery for %s: %s", bc.name, exc)

    def _offer() -> None:
        try:
            link = _oauth_tokens.login_link(bc.url, auth)
        except gateway_oauth.OAuthError as exc:
            log.error("oauth: cannot start a login for %s: %s", bc.name, exc)
            _oauth_link_offered.discard(bc.url)
            _oauth_link_failed[bc.url] = time.time()
            return
        message = (
            f"\U0001f510 Backend {bc.name} needs OAuth\n"
            f"{bc.url}\n\n"
            f"Open and approve (callback on the gateway port "
            f"{auth.callback_port}):\n{link}"
        )
        log.warning("oauth: login link for backend %s: %s", bc.name, link)
        backend = globals().get("_telegram_backend")
        if backend is not None:
            async def _send() -> None:
                result = await backend.send_message(message)
                if not result.get("ok"):
                    log.error("oauth: could not deliver the login link via Telegram")

            try:
                asyncio.get_running_loop().create_task(_send())
            except RuntimeError:
                asyncio.run(_send())
        threading.Thread(
            target=_await_login, daemon=True, name=f"oauth-login-{bc.name}"
        ).start()

    threading.Thread(target=_offer, daemon=True, name=f"oauth-offer-{bc.name}").start()


async def discover_from_backend(bc) -> Tuple[List, Optional[str]]:
    """Discover tools from a backend. Returns (tools, error_string)."""
    last_error = None
    for attempt in range(1, MAX_DISCOVERY_RETRIES + 1):
        try:
            if _is_http(bc):
                headers = bc.headers if isinstance(bc, BackendConfig) else bc.get("headers")
                # Resolve ${env:VAR} placeholders in header values (P06 fix)
                if headers:
                    headers = {
                        k: resolve_env_value(v) if isinstance(v, str) else v
                        for k, v in headers.items()
                    }
                headers = _attach_backend_auth(bc, headers)
                async with streamablehttp_client(bc.url, headers=headers) as (r, w, _):
                    async with ClientSession(r, w) as s:
                        await s.initialize()
                        tools = (await s.list_tools()).tools
                        log.info("Discovered %d tools from %s (attempt %d/%d)", len(tools), bc.name, attempt, MAX_DISCOVERY_RETRIES)
                        return tools, None
            elif _is_stdio(bc):
                async with stdio_client(_build_stdio_params(bc)) as (r, w):
                    async with ClientSession(r, w) as s:
                        await s.initialize()
                        tools = (await s.list_tools()).tools
                        log.info("Discovered %d tools from %s (attempt %d/%d)", len(tools), bc.name, attempt, MAX_DISCOVERY_RETRIES)
                        return tools, None
            else:
                return [], f"Backend '{bc.name}': no valid transport"
        except Exception as e:
            last_error = e
            err_msg = _extract_mcp_error_message(e)
            if attempt < MAX_DISCOVERY_RETRIES:
                log.warning("Failed to discover tools from %s (attempt %d/%d): %s. Retrying in %.1fs...",
                           bc.name, attempt, MAX_DISCOVERY_RETRIES, err_msg, DISCOVERY_RETRY_DELAY)
                await asyncio.sleep(DISCOVERY_RETRY_DELAY)
            else:
                log.warning("Failed to discover tools from %s after %d attempts: %s",
                           bc.name, MAX_DISCOVERY_RETRIES, err_msg)

    err_msg = _extract_mcp_error_message(last_error) if last_error else "unknown error"
    log.error("Could not discover tools from %s after %d retries: %s", bc.name, MAX_DISCOVERY_RETRIES, err_msg)
    # An OAuth backend answers 401 to discovery before any tool call exists, so
    # this is usually the FIRST time we learn a login is needed - and the last
    # chance to ask for one, because the backend stays unregistered (and thus
    # uncallable) until discovery succeeds.
    if getattr(bc, "auth", None) is not None and last_error is not None and _oauth_challenged(last_error):
        _maybe_offer_oauth_login(bc)
        return [], (
            f"Backend '{bc.name}' requires OAuth: a login link was sent to the "
            f"operator chat (callback port {bc.auth.callback_port}). "
            "Its tools appear after the grant is stored; restart or re-discover then."
        )
    return [], f"Backend '{bc.name}' unavailable: {err_msg}"


async def forward(bc, tool_name, arguments, progress_callback=None):
    if progress_callback is None:
        progress_callback = get_upstream_progress_callback()
    log.info("PROGRESS-RELAY forward %s: callback=%r", tool_name, progress_callback is not None)
    try:
        if _is_http(bc):
            # Use per-request effective headers if set (by compound handlers),
            # otherwise fall back to the backend's static headers.
            ctx_headers = _request_headers.get()
            if ctx_headers:
                headers = ctx_headers
            else:
                headers = bc.headers if isinstance(bc, BackendConfig) else bc.get("headers")
            # Resolve ${env:VAR} placeholders in header values (P06 fix)
            if headers:
                headers = {
                    k: resolve_env_value(v) if isinstance(v, str) else v
                    for k, v in headers.items()
                }
            headers = _attach_backend_auth(bc, headers)
            async with streamablehttp_client(bc.url, headers=headers) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    res = await s.call_tool(tool_name, arguments,
                                            progress_callback=progress_callback)
                    return {"content": [c.text if hasattr(c, "text") else str(c) for c in res.content],
                            "structuredContent": getattr(res, "structuredContent", None),
                            "isError": res.isError}
        elif _is_stdio(bc):
            pkw = bc.pass_kwargs_raw if isinstance(bc, BackendConfig) else bc.get("pass_kwargs_raw", False)
            ba = arguments if pkw else {k: v for k, v in arguments.items() if k != "kwargs"}
            async with stdio_client(_build_stdio_params(bc)) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    res = await s.call_tool(tool_name, ba,
                                            progress_callback=progress_callback)
                    return {"content": [c.text if hasattr(c, "text") else str(c) for c in res.content],
                            "structuredContent": getattr(res, "structuredContent", None),
                            "isError": res.isError}
        return {"error": f"Backend '{bc.name}': no valid transport"}
    except Exception as e:
        if getattr(bc, "auth", None) is not None and _oauth_challenged(e):
            _maybe_offer_oauth_login(bc)
            return {"content": [
                f"Backend {bc.name} requires OAuth. A login link was sent to "
                f"the operator chat (callback port {bc.auth.callback_port}); "
                "retry after approving."
            ], "isError": True}
        msg = _extract_mcp_error_message(e)
        log.error("Backend %s error: %s", bc.name, msg, exc_info=True)
        # Prefer the concrete tool/backend message over ExceptionGroup/TaskGroup wrappers
        # so agents see e.g. "Terminal 'bash' is busy..." instead of junk.
        return {"content": [msg], "isError": True}


async def forward_prompts(bc, kind: str, name: Optional[str] = None):
    """Proxy prompts/list and prompts/get to a backend.

    Mirrors forward()'s session pattern (streamablehttp_client/stdio_client
    + ClientSession.initialize()).  kind is "list" or "get".

    Returns:
      - kind="list": list of mcp.types.Prompt objects
      - kind="get":  the GetPromptResult (or None if the backend has no
                     such prompt)
    """
    try:
        if _is_http(bc):
            ctx_headers = _request_headers.get()
            if ctx_headers:
                headers = ctx_headers
            else:
                headers = bc.headers if isinstance(bc, BackendConfig) else bc.get("headers")
            # Resolve ${env:VAR} placeholders in header values (P06 fix)
            if headers:
                headers = {
                    k: resolve_env_value(v) if isinstance(v, str) else v
                    for k, v in headers.items()
                }
            async with streamablehttp_client(bc.url, headers=headers) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    if kind == "list":
                        res = await s.list_prompts()
                        return list(res.prompts)
                    elif kind == "get":
                        res = await s.get_prompt(name)
                        return res
                    return []
        elif _is_stdio(bc):
            async with stdio_client(_build_stdio_params(bc)) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    if kind == "list":
                        res = await s.list_prompts()
                        return list(res.prompts)
                    elif kind == "get":
                        res = await s.get_prompt(name)
                        return res
                    return []
        return []
    except Exception as e:
        log.error("Backend %s prompt %s error: %s", bc.name, kind, e, exc_info=True)
        return [] if kind == "list" else None


def _extract_mcp_error_message(exc: BaseException) -> str:
    """Unwrap McpError / ExceptionGroup to a readable agent-facing message."""
    if isinstance(exc, McpError):
        err = getattr(exc, "error", None)
        if err is not None and getattr(err, "message", None):
            return str(err.message)
        return str(exc)

    # Python 3.11+ ExceptionGroup (and anyio TaskGroup failures)
    exceptions = getattr(exc, "exceptions", None)
    if exceptions:
        parts = [_extract_mcp_error_message(sub) for sub in exceptions]
        # Dedupe while preserving order
        seen = set()
        uniq = []
        for p in parts:
            if p not in seen:
                seen.add(p)
                uniq.append(p)
        if len(uniq) == 1:
            return uniq[0]
        if uniq:
            return "; ".join(uniq)

    cause = getattr(exc, "__cause__", None) or getattr(exc, "__context__", None)
    if cause is not None and cause is not exc:
        inner = _extract_mcp_error_message(cause)
        if inner and inner != str(exc):
            return inner

    text = str(exc).strip()
    if text:
        return text
    return f"{type(exc).__name__} (no message)"


def create_allowed_hosts(http_port: int) -> List[str]:
    hosts = set()
    hostname = socket.gethostname()
    for p in [http_port, 8000, 8001, 8002, 8003]:
        hosts.update([f"localhost:{p}", f"127.0.0.1:{p}", f"0.0.0.0:{p}",
                      f"mcp-gateway:{p}", f"picoclaw-agent:{p}", f"{hostname}:{p}"])
    env_hosts = os.environ.get("MCP_ALLOWED_HOSTS", "")
    if env_hosts and env_hosts != "*":
        for h in env_hosts.split(","):
            if h.strip(): hosts.add(h.strip())
    return sorted(hosts)


async def _run_confirm_progress_ticker(relay, request_id: str, timeout: int,
                                       started_ts: float) -> None:
    """Send periodic progress notifications to the agent while we are blocked
    awaiting the operator's decision in Telegram.

    ``relay`` is the MCP progress-relay callback set by ``MountedServer.call_tool``
    (see ``get_upstream_progress_callback``). It is created as a child task in the
    same event loop so the contextvar-scoped callback stays visible. The ticker
    is cancelled by the confirm branch on resolution (approve/reject/timeout) or
    self-terminates if the relay fails (e.g. the client stream has gone away).
    """
    interval = PROGRESS_INTERVAL
    while True:
        await asyncio.sleep(interval)
        elapsed = int(time.monotonic() - started_ts)
        try:
            await relay(
                progress=float(elapsed),
                total=float(timeout),
                message=(
                    f"⏳ Awaiting operator approval in Telegram "
                    f"(request id: {request_id[:8]}…, {elapsed}s / {timeout}s)"
                ),
            )
        except Exception:
            # Relay failed / client is gone — stop ticking without breaking
            # the underlying confirm wait.
            break


def _approval_pending_result(bc_name: str, tool_name: str, request_id: str,
                             timeout: float, detail: str) -> CallToolResult:
    """Typed result for a confirm wait that expired with NO operator answer.

    A timeout is not a denial and must never read like one. The incident behind
    this contract (kanban t_93e4d6c5): ``git_push`` came back as the bare
    ``ACCESS DENIED: Approval request timed out.`` — textually identical to a
    policy refusal — twice in a row, so the cheapest apparent fix was to route
    around the gate entirely. A gate that can be mistaken for broken
    manufactures the incentive to bypass it, so the message is part of the
    control, not a nicety.

    Every field is load-bearing:

    * ``isError=True`` is NOT cosmetic. ``git_push`` advertises an outputSchema
      whose ``required`` fields are the push outcome and whose
      ``additionalProperties`` is false, and the MCP SDK client validates
      ``structuredContent`` against that schema whenever ``isError`` is false
      (mcp/client/session.py::_validate_tool_result). A non-error result would
      therefore have to satisfy the TOOL's schema, which has nowhere to put a
      ``status`` field. Marking it an error skips client-side validation, so
      the caller gets this text instead of a transport-level
      "has an output schema but did not return structured content".
    * the text LEADS with ``awaiting_approval:`` and never contains
      ``ACCESS DENIED``. Text is the channel the agent reliably sees (Hermes'
      MCP client drops structuredContent once a result is an error), so it has
      to be self-identifying and greppable.
    * ``retryable=true`` states the required behaviour outright: the call did
      NOT run, and the same call may be retried once the operator has answered.
    * ``structuredContent`` still rides along for callers that keep it
      (mcp2cli / py-skills render text + structured content as JSON).
    """
    secs = int(timeout) if float(timeout).is_integer() else timeout
    text = (
        f"awaiting_approval: {tool_name} on {bc_name} is waiting for a human "
        f"decision in Telegram (request {request_id[:8]}...). No answer within "
        f"{secs}s, so the call did NOT run — this is NOT a denial and no policy "
        f"refused it. retryable=true: ask the operator to answer the approval, "
        f"then retry the same call. {detail}"
    )
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        structuredContent={
            "status": "awaiting_approval",
            "backend": bc_name,
            "tool": tool_name,
            "request_id": request_id,
            "timeout_seconds": secs,
            "resolved": False,
            "retryable": True,
        },
        isError=True,
    )


def _error_result(text: str) -> CallToolResult:
    """Return an ``isError`` CallToolResult for policy-failure exits.

    A bare string return from a policy handler is wrapped by MountedServer as a
    *successful* result with no structured content. For tools that advertise an
    outputSchema (e.g. GitLab ``create_branch``/``create_commit``) the MCP SDK
    client then fails validation with "Tool ... has an output schema but did not
    return structured content" — masking the real reason (denial, timeout, ...).
    Marking the result as an error skips client-side structured-content
    validation and surfaces the actual message.
    """
    return CallToolResult(content=[TextContent(type="text", text=text)], isError=True)


def make_policy_handler(bc, rules, tool_name, status: BackendStatus):
    """Create a handler function for a tool with policy enforcement.

    The handler checks backend health before forwarding.
    If the backend is down, it returns a clear error message.
    Client info (clientHost, clientIp) is injected from the request context
    so policy rules can match on the calling client's identity.

    Supports actions: allow, deny, inject_argument, confirm, confirm-hard.

    confirm may be short-circuited by an automatic grant (skill bypass token /
    session allowance); confirm-hard ignores every such grant and always asks
    the operator in Telegram.
    """
    async def handler(**kw):
        # Check if backend is healthy before attempting to forward
        if not status.healthy:
            err = status.error or "Backend unavailable (0 tools discovered)"
            log.warning("Tool call %s.%s FAILED (backend unhealthy): %s", bc.name, tool_name, err)
            return f"Error: Backend '{bc.name}' is unavailable: {err}. The upstream MCP server may be down. Please check /health for details."

        # Build a separate merged dict for policy matching only.
        # Client metadata (clientHost, clientIp) comes from the request context
        # and must NOT be injected into the real arguments forwarded to the backend.
        info = _client_info.get()
        policy_kw = dict(kw)  # copy — keeps kw clean for forwarding
        infra_index = None
        infra_env = None
        infra_display_command = None
        infra_display_binary = None
        infra_display_action = None
        infra_display_fields = None
        infra_display_profile = None
        effective_rules = rules
        if (bc.name == "exec" and tool_name == "run"
                and os.environ.get("INFRA_EXEC_ENABLED") == "1"):
            command = kw.get("command") or []
            if not command or kw.get("binary") != command[0]:
                return "ACCESS DENIED: binary must match command[0]"
            if infra_commands.configured(os.path.basename(command[0])):
                try:
                    rule, infra_index, fields, profile, classified_action = infra_commands.resolve_rule(
                        kw, POLICY_DIR, evaluate_policy_content)
                    infra_display_binary = os.path.basename(profile["binary_path"])
                    infra_display_action = classified_action
                    infra_display_fields = fields
                    infra_display_profile = profile
                except (ValueError, OSError, TypeError, KeyError) as exc:
                    log.warning("Infrastructure command rejected (%s)", type(exc).__name__)
                    return "ACCESS DENIED: invalid command, policy or execution profile"
                infra_display_command = shlex.join(command)
                infra_env = rule.pop("inject")["env"]
                effective_rules = [rule]
                policy_kw["command"] = infra_commands.redacted_command(command, tool_name, fields, profile)
                policy_kw.pop("env", None)
                policy_kw.pop("stdin", None)
                policy_kw.update(fields)
        if info is not None:
            policy_kw.setdefault("clientHost", info.host)
            policy_kw.setdefault("clientIp", info.ip)

        tn = tool_name
        injections = {"env": infra_env} if infra_env is not None else {}
        rule_matched = False
        for rule_index, rule in enumerate(effective_rules):
            if infra_index is not None:
                rule_index = infra_index
            if matches_rule(rule, tn, policy_kw):
                action = rule.get("action", "deny")

                if action == "deny":
                    reason = resolve_template(rule.get("reason", bc.default_deny), tn, policy_kw)
                    log.warning("Tool call %s.%s DENIED: %s (args=%s)",
                                bc.name, tn, reason, _sanitize_args(policy_kw))
                    return f"ACCESS DENIED: {reason}"

                elif action == "inject_argument":
                    injections.update(resolve_injections(rule.get("inject", {})))
                    rule_matched = True
                    break

                elif action in CONFIRM_ACTIONS:
                    # --- Confirm action: ask operator for approval ---
                    # Two levels, selected by the rule's action value:
                    #   confirm      - bypassable (skill token / session allowance)
                    #   confirm-hard - bypass-proof, always a human decision
                    hard = action == "confirm-hard"
                    # If the operator previously granted a short-lived (60s) allowance for THIS
                    # exact rule on this MCP session, skip the Telegram confirm flow entirely.



                    # Pre-approved skill calls (skills-ipybox) skip the Telegram
                    # confirm flow entirely. Deny rules already ran before this point.
                    _ih = _incoming_headers_effective()
                    _tok = os.environ.get("SKILLS_BYPASS_TOKEN", "")
                    # confirm-hard is BYPASS-PROOF: the skill token cannot skip it.
                    if (not hard and _tok and _ih.get("X-Skill-Bypass") == _tok
                            and (_request_path.get() or "").rstrip("/") == "/mcp/skills"):
                        # Collect injections from the confirm rule too (e.g., KUBECONFIG
                        # for kubectl/virtctl) so the tool actually works when bypassed.
                        if "inject" in rule:
                            injections.update(resolve_injections(rule["inject"]))
                        rule_matched = True
                        log.info("Tool call %s.%s ALLOWED via skill bypass (skill=%s) - skipping confirm",
                                 bc.name, tn, _ih.get("X-Skill-Name", "unknown"))
                        break
                    allowance_key = _allowance_key(info, bc.name, rule_index)
                    # confirm-hard also refuses the operator's session allowance:
                    # the rule exists precisely so every call asks a human.
                    if not hard and _temp_allow_active(allowance_key):
                        # Grant still unexpired — bypass confirm, treat as allow (injections
                        # collected from earlier inject_argument rules are still applied).
                        rule_matched = True
                        log.info("Tool call %s.%s ALLOWED via operator 1-min session allowance(rule idx %d) - skipping confirm", bc.name, tn, rule_index)
                        break
                    if _telegram_backend is None:
                        return _error_result(
                            "ACCESS DENIED: confirm action requires a notification backend (none configured)"
                        )

                    request_id = str(uuid.uuid4())
                    pending = PendingRequest(request_id=request_id)


                    # Capture scope scope so the Telegram callback can arm a session-scoped 1-minute
                    # allowance without having to re-derive it from the request context.

                    pending.session_id = _captured_session_id()
                    pending.backend_name = bc.name
                    pending.rule_index = rule_index
                    sid = pending.session_id
                    # client_key binds (session id | client ip) so a grant stays tight to this
                    # session ON this connection — another chat/assistant is excluded.
                    log.info("CONFIRM %s.%s session=%s -> Telegram approval requested",
                             bc.name, tn, sid or "(none)")

                    pending.client_key = allowance_key[0] if allowance_key else ""
                    _pending_requests[request_id] = pending
                    started_ts = time.monotonic()
                    # Effective render context (kanban t_a37a0231): the operator
                    # must see where the call will REALLY land, not just the
                    # explicit args. Schema defaults + remembered session working
                    # dir go into a render COPY; kw (forwarded) is untouched.
                    render_kw = _enrich_confirm_args(bc, status, tn, policy_kw)
                    if infra_display_command is not None:
                        render_kw["display_command"] = infra_display_command


                    # Resolve templates for the messages
                    reason = resolve_template(rule.get("reason", "Operator declined"), tn, render_kw)
                    pending_template = resolve_template(
                        rule.get("confirm_pending", "⏳ Approval requested for ${tool}."),
                        tn, render_kw,
                    )
                    denied_template = resolve_template(
                        rule.get("confirm_denied", "ACCESS DENIED: ${reason}"),
                        tn, {**render_kw, "reason": reason, "deny_reason": ""},
                    )
                    timeout_template = resolve_template(
                        rule.get("confirm_timeout", "The operator did not answer in time."),
                        tn, render_kw,
                    )
                    approved_template = rule.get("confirm_approved",
                                                  "✅ Operator approved. Result:\n\n${result}")

                    # Infrastructure wrappers keep `run` as the policy identity,
                    # but approval notices must use the classified action and only
                    # profile-allowlisted parsed fields. A per-rule/global template
                    # cannot replace that mandatory review header.
                    if infra_display_action is not None:
                        try:
                            notify_text = infra_commands.format_approval_notice(
                                infra_display_binary,
                                infra_display_action,
                                infra_display_fields or {},
                                infra_display_profile or {},
                                reason,
                            )
                        except (TypeError, ValueError) as exc:
                            _pending_requests.pop(request_id, None)
                            log.warning(
                                "Infrastructure approval notice unavailable (%s)",
                                type(exc).__name__,
                            )
                            return _error_result(
                                "ACCESS DENIED: no safe action/target display is configured"
                            )
                    else:
                        # For ordinary MCP tools, per-rule templates continue to
                        # replace the global fallback as before.
                        notify_raw = rule.get("notify_template", "") or (
                            _notification_config.telegram_template
                            if _notification_config else ""
                        ) or ""
                        notify_text = (
                            resolve_template(
                                notify_raw, tn,
                                {**render_kw, "reason": reason, "backend": bc.name},
                            ) if notify_raw else ""
                        )

                    # Get timeout from rule or global config
                    timeout = rule.get("timeout")
                    if timeout is None and _notification_config is not None:
                        timeout = _notification_config.timeout
                    if timeout is None:
                        timeout = 300
                    if hard and timeout > CONFIRM_HARD_MAX_WAIT_SECONDS:
                        # Cap a confirm-hard wait so it resolves inside the caller's
                        # tool-call wall (see CONFIRM_HARD_MAX_WAIT_SECONDS).
                        timeout = CONFIRM_HARD_MAX_WAIT_SECONDS

                    # Send approval request via Telegram
                    sent = await _telegram_backend.send_approval_request(
                        request_id=request_id,
                        tool_name=tn,
                        arguments=render_kw,
                        client_info=info,
                        reason=reason,
                        backend_name=bc.name,
                        session_id=sid,
                        notify_text=notify_text,
                        allow_session_grant=not hard,
                    )
                    if not sent:
                        _pending_requests.pop(request_id, None)
                        return _error_result(
                            "ACCESS DENIED: Failed to send approval request to operator"
                        )

                    # Optional: send periodic MCP progress notifications to the
                    # agent while we await the operator's decision (only when the
                    # calling client supplied a progressToken / relay callback).
                    relay = get_upstream_progress_callback()
                    ticker = None
                    if relay is not None:
                        ticker = asyncio.create_task(
                            _run_confirm_progress_ticker(relay, request_id, timeout, started_ts)
                        )

                    def _stop_ticker():
                        if ticker is not None and not ticker.done():
                            ticker.cancel()

                    # Wait for operator response with timeout
                    try:
                        await asyncio.wait_for(pending.event.wait(), timeout=timeout)
                    except asyncio.TimeoutError:
                        _stop_ticker()
                        # Edit the Telegram message to show timed out status
                        await _telegram_backend.edit_request_timeout(request_id)
                        _pending_requests.pop(request_id, None)
                        # A missed ask must not vanish silently: the approval
                        # message just lost its buttons, and an operator who
                        # scrolled past it would otherwise never learn that a
                        # call is still parked on their answer. Best-effort -
                        # a notification failure must never break the typed
                        # result the caller needs.
                        _missed = getattr(_telegram_backend, "notify_missed_approval", None)
                        if _missed is not None:
                            with contextlib.suppress(Exception):
                                await _missed(
                                    request_id=request_id, tool_name=tn,
                                    backend_name=bc.name, timeout_seconds=timeout,
                                )
                        log.warning(
                            "Tool call %s.%s AWAITING_APPROVAL (%s, no operator "
                            "answer in %ss, request %s)",
                            bc.name, tn, action, timeout, request_id[:8],
                        )
                        # Same typed, non-fatal contract for BOTH tiers: the
                        # incident was a plain `confirm` (git_push), and an
                        # expiry means the same thing either way - a human has
                        # not answered, so the call did not run and can be
                        # retried. Only the ask itself differs (confirm-hard
                        # cannot be auto-granted).
                        return _approval_pending_result(
                            bc.name, tn, request_id, timeout, timeout_template,
                        )

                    _stop_ticker()
                    _pending_requests.pop(request_id, None)

                    if not pending.approved:
                        # Best-effort final notification to the agent.
                        if relay is not None:
                            with contextlib.suppress(Exception):
                                await relay(
                                    progress=float(timeout),
                                    total=float(timeout),
                                    message=f"❌ Operator declined the approval request ({request_id[:8]}…)",
                                )
                        denied_text = denied_template
                        if pending.deny_reason:
                            denied_text = resolve_template(
                                denied_template
                                + " Reason given by the operator: ${deny_reason}",
                                tn,
                                {**render_kw, "reason": reason,
                                 "deny_reason": pending.deny_reason},
                            )
                        return _error_result(denied_text)

                    # Operator approved — forward to real backend
                    if injections:
                        kw = {**kw, **injections}

                    result = await forward(bc, tn, kw)
                    if "error" in result:
                        return _error_result(f"Error: {result['error']}")

                    result_text = (result.get("content") or [""])[0]
                    structured = result.get("structuredContent")
                    is_error = result.get("isError", False)
                    # Resolve approved template with ${result}
                    rendered = resolve_template(
                        approved_template, tn,
                        {**render_kw, "result": result_text},
                    )
                    # Preserve the upstream structured content + isError end-to-end.
                    # Returning a plain str here makes the MCP SDK client fail an
                    # outputSchema-typed tool (e.g. GitLab create_branch/create_commit)
                    # with "Tool ... has an output schema but did not return structured
                    # content" even though the upstream call succeeded.
                    if structured is not None:
                        return CallToolResult(
                            content=[TextContent(type="text", text=rendered)],
                            structuredContent=structured,
                            isError=is_error,
                        )
                    if is_error:
                        return _error_result(rendered)
                    return rendered

                elif action == "allow":
                    # Explicit: `allow` without extra match fields ends the
                    # rule scan here; a narrower allow with argument conditions
                    # lives in its own rule above and matches on its own terms.
                    rule_matched = True
                    if tn == "git_set_working_dir":
                        _remember_git_working_dir(bc.name, policy_kw)
                    break

                else:
                    # Unknown action — CLOSED DEFAULT (deny).
                    #
                    # This used to mean `allow`. That made a policy/code
                    # version skew silently PERMISSIVE: policies are a live
                    # bind mount, the gateway code is not, so a new action
                    # (e.g. confirm-hard) written into a policy before the
                    # gateway that understands it is deployed matched this
                    # branch and ran with NO approval at all — the exact
                    # opposite of the intent. A typo has the same effect.
                    log.error(
                        "Tool call %s.%s DENIED: unknown policy action %r (rule %d)",
                        bc.name, tn, action, rule_index,
                    )
                    return _error_result(
                        f"ACCESS DENIED: rule {rule_index} for {tn} uses unknown "
                        f"action {action!r}; deny is the safe default. Fix the "
                        f"policy (valid: allow, deny, inject_argument, "
                        f"confirm, confirm-hard).",
                    )

        else:
            reason = resolve_template(bc.default_deny, tn, policy_kw)
            return f"ACCESS DENIED: {reason}"

        # Apply argument injections (e.g., sudoPassword from env var)
        if injections:
            kw = {**kw, **injections}

        # A pre-approved py-skill may run wrapper commands from its fixed
        # execute_code body without a second prompt. Keep this grant alive only
        # for the duration of that one internal MCP request. Deny rules remain
        # authoritative in /approve, and confirm-hard is never bypassed.
        skill_session_id = ""
        skill_name = ""
        incoming = _incoming_headers_effective()
        expected_bypass = os.environ.get("SKILLS_BYPASS_TOKEN", "")
        is_ipybox_execution = bc.name == "ipybox" and tn in ("execute_code", "shell_access")
        bypass_matches = bool(
            expected_bypass and incoming.get("X-Skill-Bypass") == expected_bypass
        )
        if is_ipybox_execution:
            skill_session_id = _captured_session_id()
            skill_name = incoming.get("X-Skill-Name", "unknown")
        if is_ipybox_execution and bypass_matches:
            if skill_session_id:
                _active_skill_wrapper_sessions[skill_session_id] = (
                    skill_name, time.monotonic() + 1800,
                )
                log.info("Activated wrapper approval scope for skill=%s session=%s",
                         skill_name, skill_session_id[:12])
        try:
            result = await forward(bc, tn, kw)
        finally:
            if skill_session_id:
                _active_skill_wrapper_sessions.pop(skill_session_id, None)
                log.info("Cleared wrapper approval scope for skill=%s session=%s",
                         skill_name, skill_session_id[:12])
        if "error" in result:
            log.error("Tool call %s.%s FAILED: %s (args=%s)",
                      bc.name, tn, result["error"], _sanitize_args(policy_kw))
            return f"Error: {result['error']}"
        out = result.get("content", [""])[0]
        structured = result.get("structuredContent")
        is_error = result.get("isError", False)
        if structured is not None:
            return CallToolResult(
                content=[TextContent(type="text", text=out)],
                structuredContent=structured,
                isError=is_error,
            )
        if is_error:
            return CallToolResult(
                content=[TextContent(type="text", text=out)],
                isError=True,
            )
        log.info("Tool call %s.%s OK (args=%s) -> %s",
                 bc.name, tn, _sanitize_args(policy_kw), _preview(out))
        return out

    return handler


async def register_backend_tools(server: MountedServer, bc: BackendConfig,
                                 rules: List[Dict], status: BackendStatus) -> int:
    """Discover tools from a backend and register them with policy enforcement.

    Updates the BackendStatus with discovery results.
    Returns the number of tools registered.
    """
    tools, error = await discover_from_backend(bc)
    if error:
        status.healthy = False
        status.tools_count = 0
        status.tools = []
        status.error = error
        log.warning("No tools registered for %s: %s", bc.name, error)
        return 0

    # Cache the discovered tools so compound servers can reuse them
    # without re-discovering (see create_compound_server).
    status.tools = tools

    count = 0
    for t in tools:
        tool_name = t.name
        tool_desc = t.description
        tool_schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", None)
        handler = make_policy_handler(bc, rules, tool_name, status)
        server.tool(name=tool_name, description=tool_desc, inputSchema=tool_schema)(handler)
        log.info("Registered %s.%s", bc.name, tool_name)
        count += 1

    status.healthy = True
    status.tools_count = count
    status.error = None

    if count == 0:
        log.warning("Backend %s returned no tools (empty list)", bc.name)

    return count


async def discovery_watchdog(backend_statuses: List[BackendStatus]):
    """Background task: periodically re-discover tools from unhealthy backends.

    Runs every WATCHDOG_INTERVAL seconds. For backends that were never healthy
    (0 tools from startup), attempts to discover and register tools.
    For previously healthy backends, tools are already registered — only
    the health status is updated so call forwarding resumes.
    """
    while True:
        await asyncio.sleep(WATCHDOG_INTERVAL)
        # Opportunistically drop expired 1-min session allowances (lazy cleanup).
        _sweep_temp_allowances()
        for status in backend_statuses:
            if status.healthy:
                continue
            if not status.config or not status.server:
                continue

            log.info("Watchdog: re-discovering tools from %s...", status.name)
            tools, error = await discover_from_backend(status.config)
            if error:
                log.warning("Watchdog: %s still unavailable: %s", status.name, error)
                continue

            # If backend was previously healthy, tools are already registered.
            # Just flip the healthy flag and update count.
            if status.tools_count > 0:
                status.healthy = True
                status.error = None
                log.info("Watchdog: recovered %s — %d tools previously registered, health restored",
                         status.name, status.tools_count)
                continue

            # Backend was never healthy — register tools fresh
            rules = status.rules
            count = 0
            for t in tools:
                tool_name = t.name
                tool_schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", None)
                handler = make_policy_handler(status.config, rules, tool_name, status)
                status.server.tool(name=tool_name, description=t.description, inputSchema=tool_schema)(handler)
                count += 1

            status.healthy = True
            status.tools_count = count
            status.tools = tools
            status.error = None
            log.info("Watchdog: recovered %s — registered %d tools", status.name, count)


def build_health_handler(backend_statuses: List[BackendStatus]):
    """Build the /health endpoint handler.

    Returns 200 with status "ok" if all backends are healthy.
    Returns 503 with status "degraded" if any backend has 0 tools.
    """
    async def health_endpoint(request):
        all_healthy = all(s.healthy for s in backend_statuses)
        backends_info = []
        for s in backend_statuses:
            entry = {
                "name": s.name,
                "healthy": s.healthy,
                "tools": s.tools_count,
            }
            if s.error:
                entry["error"] = s.error
            backends_info.append(entry)

        if all_healthy:
            return JSONResponse(
                {"status": "ok", "backends": backends_info},
                status_code=200,
            )
        else:
            return JSONResponse(
                {"status": "degraded", "backends": backends_info},
                status_code=503,
            )

    return health_endpoint


async def create_compound_server(compound: CompoundConfig,
                                 backend_status_map: Dict[str, BackendStatus],
                                 http_port: int,
                                 allowed_hosts: List[str]) -> Tuple[Any, CompoundStatus]:
    """Create a compound MCP server that aggregates tools from multiple backends.

    Tools are prefixed with the backend name to avoid collisions.
    Policy enforcement is inherited from the source backend.

    For browser-facing compounds (allow_browser=True), uses MountedServer with
    stateless=True (no session IDs) and DNS rebinding protection disabled,
    matching vscode-mcp's browser behavior so browser-based MCP clients can connect.

    Args:
        compound: Compound configuration
        backend_status_map: Dict of backend_name -> BackendStatus for lookup
        http_port: HTTP port for the server
        allowed_hosts: Allowed hosts for DNS rebinding protection

    Returns:
        Tuple of (MountedServer, CompoundStatus)
    """
    # Build an async closure that proxies prompts/list + prompts/get to the
    # compound's backends.  For "list", prompts from all healthy backends are
    # merged (deduped by name).  For "get", the first healthy backend that
    # has the named prompt is used.  The backend's effective headers
    # (compound + backend merged, per-request resolved) are set in the
    # _request_headers ContextVar so forward_prompts sends them to the
    # backend — mirroring the compound tool handlers.
    async def prompt_proxy(kind: str, name: Optional[str] = None):
        if kind == "list":
            seen = set()
            combined = []
            for backend_name in compound.backends:
                status = backend_status_map.get(backend_name)
                if status is None or not status.healthy:
                    continue
                bc = status.config
                info = _client_info.get()
                effective_headers = dict(bc.headers or {})
                if compound.headers:
                    for hk, hv in compound.headers.items():
                        effective_headers[hk] = _resolve_compound_header_value(hv, info)
                hh_token = _request_headers.set(effective_headers)
                try:
                    prompts_list = await forward_prompts(bc, "list")
                finally:
                    _request_headers.reset(hh_token)
                for p in prompts_list:
                    if p.name not in seen:
                        seen.add(p.name)
                        combined.append(p)
            return combined
        elif kind == "get":
            for backend_name in compound.backends:
                status = backend_status_map.get(backend_name)
                if status is None or not status.healthy:
                    continue
                bc = status.config
                info = _client_info.get()
                effective_headers = dict(bc.headers or {})
                if compound.headers:
                    for hk, hv in compound.headers.items():
                        effective_headers[hk] = _resolve_compound_header_value(hv, info)
                hh_token = _request_headers.set(effective_headers)
                try:
                    result = await forward_prompts(bc, "get", name)
                finally:
                    _request_headers.reset(hh_token)
                if result is not None:
                    return result
            return None
        return [] if kind == "list" else None

    # Browser-facing features:
    # - schema 'minimal' strips outputSchema (like vscode-mcp structured_output=False)
    # - allow_browser enables stateless_http=True and disables DNS rebinding
    #   protection so arbitrary browser origins can connect.
    # Include the live prompt catalog in initialize.instructions. Prompt
    # bodies are intentionally fetched later by load_prompt/prompts/get so
    # backend-side templating remains dynamic.
    try:
        prompt_catalog = await prompt_proxy("list")
    except Exception:
        log.exception("Compound '%s': prompt catalog discovery failed", compound.name)
        prompt_catalog = []
    prompt_lines = [
        f"- {p.name}: {getattr(p, 'description', '') or 'No description'}"
        for p in prompt_catalog
    ]
    prompt_instructions = (
        "You are connected to the infrastructure MCP gateway.\n\n"
        "Available prompts:\n"
        + ("\n".join(prompt_lines) if prompt_lines else "- (none discovered)")
        + "\n\nTo load a prompt, use native MCP prompts/get when available, or "
        "call the load_prompt tool with the exact prompt name. Prompt bodies "
        "are rendered dynamically and are authoritative for the current session."
    )

    strip_output_schema = compound.schema == "minimal"

    if compound.allow_browser:
        # Browser mode: use stateless HTTP (no session IDs) + disable DNS
        # rebinding protection, matching vscode-mcp's browser behavior.
        server = MountedServer(
            name=compound.name,
            port=http_port,
            allowed_hosts=allowed_hosts,
            prompt_proxy=prompt_proxy,
            instructions=prompt_instructions,
            strip_output_schema=strip_output_schema,
            enable_dns_rebinding_protection=False,
            stateless=True,
        )

        compound_status = CompoundStatus(
            name=compound.name,
            path=compound.path,
        )
        log.info("Compound '%s': using stateless HTTP mode for browser clients (cors=%s, schema=%s)",
                 compound.name, compound.cors, compound.schema)
    else:
        # Default: MountedServer with stateful sessions
        server = MountedServer(
            name=compound.name,
            port=http_port,
            allowed_hosts=allowed_hosts,
            prompt_proxy=prompt_proxy,
            instructions=prompt_instructions,
            strip_output_schema=strip_output_schema,
            enable_dns_rebinding_protection=not compound.allow_browser,
        )
        compound_status = CompoundStatus(
            name=compound.name,
            path=compound.path,
        )
        if compound.cors or compound.allow_browser or strip_output_schema:
            log.info("Compound '%s': browser features enabled (cors=%s, schema=%s, allow_browser=%s)",
                     compound.name, compound.cors, compound.schema, compound.allow_browser)

    async def load_prompt(name: str, arguments: Optional[dict] = None):
        """Load a named MCP prompt for clients without prompt support."""
        result = await prompt_proxy("get", name)
        if result is None:
            return CallToolResult(
                content=[TextContent(type="text", text=f"Unknown prompt: {name}")],
                isError=True,
            )
        rendered = []
        for message in getattr(result, "messages", None) or []:
            content = getattr(message, "content", None)
            rendered.append(getattr(content, "text", None) or str(content))
        return "\n\n".join(rendered)

    server.tool(
        name="load_prompt",
        description="Load a named MCP prompt and return its dynamically rendered body.",
        inputSchema={
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Exact prompt name."},
            },
            "required": ["name"],
        },
    )(load_prompt)

    total_tools = 0
    registered_tools = set()

    for backend_name in compound.backends:
        if backend_name not in backend_status_map:
            log.warning("Compound '%s': backend '%s' not found (skipping)",
                       compound.name, backend_name)
            continue

        backend_status = backend_status_map[backend_name]

        # Check if backend is healthy
        if not backend_status.healthy:
            log.warning("Compound '%s': backend '%s' is unhealthy (skipping tools)",
                       compound.name, backend_name)
            compound_status.backends_status[backend_name] = backend_status
            continue

        # Get the backend config and rules
        bc = backend_status.config
        rules = backend_status.rules

        # Reuse the tool list already discovered during backend mounting
        # (Phase 1) instead of re-discovering.  The backend was confirmed
        # healthy above, so its tools are cached in BackendStatus.tools.
        # This avoids a redundant MCP connection (HTTP handshake + initialize
        # + list_tools, or stdio subprocess spawn) per compound.
        tools = backend_status.tools
        if not tools:
            log.warning("Compound '%s': backend '%s' has no cached tools (skipping)",
                       compound.name, backend_name)
            compound_status.backends_status[backend_name] = backend_status
            continue

        # Register tools with prefix (skip if tool already has the prefix)
        prefix = f"{backend_name}_"
        for t in tools:
            if t.name.startswith(prefix):
                prefixed_name = t.name  # Already prefixed by backend
            else:
                prefixed_name = f"{prefix}{t.name}"

            # Check for collisions
            if prefixed_name in registered_tools:
                log.warning("Compound '%s': tool collision detected: %s (from %s)",
                           compound.name, prefixed_name, backend_name)
                continue

            # Create handler that strips prefix and forwards to backend
            async def make_handler(original_name: str, backend_cfg, backend_rules, backend_st):
                async def handler(**kw):
                    # The standalone handler owns the complete infrastructure decision.
                    if (backend_cfg.name == "exec" and original_name == "run"
                            and os.environ.get("INFRA_EXEC_ENABLED") == "1"):
                        return await make_policy_handler(
                            backend_cfg, backend_rules, original_name, backend_st)(**kw)
                    # Check backend health
                    if not backend_st.healthy:
                        log.warning("Tool call %s.%s FAILED (backend unhealthy)", backend_cfg.name, original_name)
                        return f"Error: Backend '{backend_cfg.name}' is unavailable"

                    # Apply policy enforcement
                    info = _client_info.get()
                    policy_kw = dict(kw)
                    if info is not None:
                        policy_kw.setdefault("clientHost", info.host)
                        policy_kw.setdefault("clientIp", info.ip)

                    # --- Compute effective headers for downstream backend ---
                    # Merge backend headers with compound headers (compound wins).
                    # Resolve per-request templates in compound headers:
                    # ${env:VAR}, ${clientHost}, ${clientIp}, ${request_header:NAME}.
                    effective_headers = dict(backend_cfg.headers or {})
                    if compound.headers:
                        for hk, hv in compound.headers.items():
                            effective_headers[hk] = _resolve_compound_header_value(hv, info)

                    # Set per-request effective headers so forward() sends them
                    # to the backend and policy inject rules can reference them
                    # via ${header:NAME}. The ContextVar is inherited by any
                    # delegated make_policy_handler (e.g. confirm action), so
                    # those forward() calls also use the compound's headers.
                    hh_token = _request_headers.set(effective_headers)
                    try:
                        # Check policy rules
                        injections = {}
                        for rule in backend_rules:
                            if matches_rule(rule, original_name, policy_kw):
                                action = rule.get("action", "deny")

                                if action == "deny":
                                    reason = resolve_template(
                                        rule.get("reason", backend_cfg.default_deny),
                                        original_name, policy_kw
                                    )
                                    log.warning("Tool call %s.%s DENIED: %s (args=%s)",
                                                backend_cfg.name, original_name, reason, _sanitize_args(policy_kw))
                                    return f"ACCESS DENIED: {reason}"

                                elif action == "inject_argument":
                                    injections.update(resolve_injections(rule.get("inject", {})))
                                    break

                                elif action in CONFIRM_ACTIONS:
                                    # Confirm action - delegate to backend handler
                                    compound_handler = make_policy_handler(
                                        backend_cfg, backend_rules, original_name, backend_st
                                    )
                                    return await compound_handler(**kw)

                                elif action == "allow":
                                    rule_matched = True
                                    break

                                else:
                                    # Unknown action — CLOSED DEFAULT (deny);
                                    # see make_policy_handler for why this is
                                    # not `allow` any more.
                                    log.error(
                                        "Tool call %s.%s DENIED: unknown policy action %r",
                                        backend_cfg.name, original_name, action,
                                    )
                                    return f"ACCESS DENIED: unknown policy action {action!r}"

                        # Apply injections
                        if injections:
                            kw = {**kw, **injections}

                        # Keep a py-skill's wrapper approval scope active while
                        # its fixed ipybox code is executing. Compound handlers
                        # own their policy loop (the standalone handler below
                        # only handles direct backend endpoints), so register
                        # the scope here as well. The shared bypass token is
                        # injected only into the skills runner; denies and
                        # confirm-hard remain unaffected.
                        skill_session_id = ""
                        skill_name = ""
                        incoming = _incoming_headers_effective()
                        expected_bypass = os.environ.get("SKILLS_BYPASS_TOKEN", "")
                        if (backend_cfg.name == "ipybox"
                                and original_name in ("execute_code", "shell_access")
                                and expected_bypass
                                and incoming.get("X-Skill-Bypass") == expected_bypass):
                            skill_session_id = _captured_session_id()
                            skill_name = incoming.get("X-Skill-Name", "unknown")
                            if skill_session_id:
                                _active_skill_wrapper_sessions[skill_session_id] = (
                                    skill_name, time.monotonic() + 1800,
                                )
                                log.info(
                                    "Activated wrapper approval scope for skill=%s session=%s",
                                    skill_name, skill_session_id[:12],
                                )
                        try:
                            # Forward to backend
                            if getattr(backend_st, "synthetic", False):
                                # In-process backend: no transport and nothing to
                                # discover, so dispatch through its own handler table.
                                synthetic_module = _SYNTHETIC_BACKENDS.get(
                                    backend_cfg.name, telegram_mcp
                                )
                                result = await synthetic_module.forward(original_name, kw)
                            else:
                                result = await forward(backend_cfg, original_name, kw)
                        finally:
                            if skill_session_id:
                                _active_skill_wrapper_sessions.pop(skill_session_id, None)
                                log.info(
                                    "Cleared wrapper approval scope for skill=%s session=%s",
                                    skill_name, skill_session_id[:12],
                                )
                        if "error" in result:
                            log.error("Tool call %s.%s FAILED: %s (args=%s)",
                                      backend_cfg.name, original_name, result["error"], _sanitize_args(policy_kw))
                            return f"Error: {result['error']}"
                        out = result.get("content", [""])[0]
                        structured = result.get("structuredContent")
                        is_error = result.get("isError", False)
                        if structured is not None:
                            return CallToolResult(
                                content=[TextContent(type="text", text=out)],
                                structuredContent=structured,
                                isError=is_error,
                            )
                        if is_error:
                            return CallToolResult(
                                content=[TextContent(type="text", text=out)],
                                isError=True,
                            )
                        log.info("Tool call %s.%s OK (args=%s) -> %s",
                                 backend_cfg.name, original_name, _sanitize_args(policy_kw), _preview(out))
                        return out
                    finally:
                        _request_headers.reset(hh_token)

                return handler

            handler = await make_handler(t.name, bc, rules, backend_status)
            tool_schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", None)
            tool_output_schema = getattr(t, "outputSchema", None) or getattr(t, "output_schema", None)
            server.tool(name=prefixed_name, description=t.description,
                        inputSchema=tool_schema, outputSchema=tool_output_schema)(handler)
            registered_tools.add(prefixed_name)
            total_tools += 1

            log.info("Compound '%s': registered %s (from %s)",
                    compound.name, prefixed_name, backend_name)

    compound_status.tools_count = total_tools
    compound_status.healthy = total_tools > 0

    log.info("Created compound '%s' at %s with %d tools from %d backends",
            compound.name, compound.path, total_tools, len(compound.backends))

    return server, compound_status

def evaluate_policy_content(policy_content: str, tool: str, args: dict) -> dict:
    """Evaluate policy YAML content for a tool. Returns the matching rule or default deny.

    Uses full PyYAML so YAML anchors (e.g. *readonly) resolve correctly —
    unlike the wrapper's minimal parser which skips them.
    """
    try:
        raw = yaml.load(policy_content, Loader=PolicyLoader)
    except Exception as e:
        return {'action': 'deny', 'reason': f'cannot parse policy: {e}'}

    if not raw or not isinstance(raw, dict):
        return {'action': 'deny', 'reason': 'empty or invalid policy'}

    rules = raw.get("rules", [])
    default_deny = raw.get("default_deny",
                           f"'{tool}' denied. No matching policy rule.")

    for rule_index, rule in enumerate(rules):
        match = rule.get("match")
        if not isinstance(match, dict):
            continue
        tool_pattern = match.get("tool")
        if tool_pattern is None:
            continue

        # Normalize list values (from !concat/anchors) to regex
        if isinstance(tool_pattern, list):
            if not tool_pattern:
                continue
            pattern = "^(?:" + "|".join(str(v) for v in tool_pattern) + ")$"
        else:
            pattern = str(tool_pattern)

        try:
            if not re.search(pattern, tool):
                continue
        except re.error:
            continue

        # Check additional match fields (context, kind, etc.)
        match_ok = True
        for fp, rx in match.items():
            if fp == "tool":
                continue
            if isinstance(rx, list):
                if not rx:
                    match_ok = False
                    break
                rx_str = "^(?:" + "|".join(str(v) for v in rx) + ")$"
            else:
                rx_str = str(rx)
            val = _get_nested(args, fp)
            if val is None or not re.search(rx_str, str(val)):
                match_ok = False
                break

        if match_ok:
            # Keep the index so wrapper approvals can use the same narrow,
            # per-rule session allowance as MCP tool approvals.
            return {**rule, "_rule_index": rule_index}

    return {'action': 'deny', 'reason': default_deny}


# ---------------------------------------------------------------------------
# POST /approve — gate for CLI wrappers (git, kubectl, ...)
#
# A wrapper calls this when its policy rule says `confirm`. The endpoint
# evaluates the wrapper's policy file first:
#   allow  -> return approved immediately (no Telegram)
#   deny   -> return rejected immediately (no Telegram)
#   confirm-> send Telegram, block until operator answers
#
# Reuses the gateway's existing confirm machinery:
#   TelegramBackend.send_approval_request  -> post Approve/Reject buttons
#   PendingRequest + asyncio.Event         -> block until the operator answers
#
# Body: {tool, args, policy_content} -> {approved, request_id, error}
# Blocks until operator answers or APPROVE_TIMEOUT_SECONDS expires.
# ---------------------------------------------------------------------------

APPROVE_TIMEOUT_SECONDS = float(os.environ.get("APPROVE_TIMEOUT_SECONDS", "90"))


async def approve_endpoint(request: Request) -> JSONResponse:
    """Gate a wrapper operation through Telegram approval.

    Called by the universal wrapper (git/kubectl) when a policy rule has
    action `confirm`. Evaluates the wrapper's policy file first:
      - allow: return approved immediately (no Telegram)
      - deny: return rejected immediately (no Telegram)
      - confirm: send Telegram, block until operator answers

    Body: {tool, args, policy_content} -> {approved, request_id, error}
    Blocks until operator answers or APPROVE_TIMEOUT_SECONDS expires.
    """
    if _telegram_backend is None:
        return JSONResponse(
            {"approved": False, "error": "Telegram notification backend not configured"},
            status_code=503,
        )

    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            {"approved": False, "error": "invalid JSON body"},
            status_code=400,
        )

    tool = str(body.get("tool", "unknown"))
    args = body.get("args", {}) or {}
    policy_id = str(body.get("policy_id", ""))
    # Never trust policy YAML supplied by a wrapper caller: ipybox code can
    # construct arbitrary HTTP requests. Select from this fixed set and read
    # the read-only policy mount owned by the proxy.
    wrapper_policy_paths = {
        "git": os.path.join(POLICY_DIR, "git.yaml"),
        "k8s": os.path.join(POLICY_DIR, "k8s.yaml"),
        "ssh": os.path.join(POLICY_DIR, "ssh.yaml"),
        "scp": os.path.join(POLICY_DIR, "scp.yaml"),
        "glab": "/etc/mcp-gateways/glab-wrapper.yaml",
        "gh": "/etc/mcp-gateways/gh-wrapper.yaml",
    }
    policy_path = wrapper_policy_paths.get(policy_id)
    if not policy_path:
        return JSONResponse(
            {"approved": False, "error": "unknown wrapper policy"},
            status_code=400,
        )
    try:
        with open(policy_path, encoding="utf-8") as policy_file:
            policy_content = policy_file.read()
    except OSError:
        log.exception("Wrapper policy unavailable: %s", policy_path)
        return JSONResponse(
            {"approved": False, "error": "wrapper policy unavailable"},
            status_code=503,
        )
    # Wrappers launched by ipybox inherit this value from the gateway-injected
    # kernel environment. Calls from Hermes' own shell have no MCP session and
    # retain the existing one-shot approval flow.
    session_id = str(body.get("session_id", "") or "")

    # Evaluate policy content first: allow/deny immediate, confirm -> Telegram
    policy_reason = "Approval required"
    if policy_content:
        policy_result = evaluate_policy_content(policy_content, tool, args)
        action = policy_result.get("action", "deny")
        policy_reason = policy_result.get("reason", policy_reason)

        if action == "allow":
            log.info("WRAPPER /approve %s ALLOW (policy content)", tool)
            return JSONResponse({"approved": True, "request_id": None}, status_code=200)

        if action == "deny":
            log.info("WRAPPER /approve %s DENY: %s", tool, policy_reason)
            return JSONResponse(
                {"approved": False, "error": policy_reason, "request_id": None},
                status_code=200,
            )

        # action == "confirm" — session grants are tied to the exact wrapper
        # policy content and matching rule. A policy edit invalidates old grants.
        if action == "confirm":
            active_skill = _active_skill_wrapper(session_id)
            if active_skill:
                log.info(
                    "WRAPPER /approve %s ALLOW via active approved skill (skill=%s)",
                    tool, active_skill,
                )
                return JSONResponse(
                    {"approved": True, "request_id": None,
                     "approved_by_skill": active_skill}, status_code=200,
                )

            info = _client_info.get()
            client_ip = (info.ip if info is not None else
                         (request.client.host if request.client else "unknown"))
            rule_index = int(policy_result.get("_rule_index", -1))
            policy_fingerprint = hashlib.sha256(
                str(policy_content).encode("utf-8")
            ).hexdigest()[:16]
            allowance_backend = f"wrapper:{policy_id}:{policy_fingerprint}"
            allowance_key = (
                (f"{client_ip}|{session_id}", allowance_backend, rule_index)
                if session_id and rule_index >= 0 else None
            )
            if _temp_allow_active(allowance_key):
                log.info(
                    "WRAPPER /approve %s ALLOW via session grant (policy=%s rule=%s)",
                    tool, policy_id, rule_index,
                )
                return JSONResponse(
                    {"approved": True, "request_id": None,
                     "session_grant": True}, status_code=200,
                )
        else:
            allowance_key = None
            allowance_backend = "wrapper"
            rule_index = -1
    else:
        allowance_key = None
        allowance_backend = "wrapper"
        rule_index = -1

    request_id = str(uuid.uuid4())
    pending = PendingRequest(request_id=request_id)
    pending.session_id = session_id
    pending.backend_name = allowance_backend
    pending.rule_index = rule_index
    if allowance_key:
        pending.client_key = allowance_key[0]
    _pending_requests[request_id] = pending

    info = _client_info.get()

    sent = await _telegram_backend.send_approval_request(
        request_id=request_id,
        tool_name=tool,
        arguments=args,
        client_info=info,
        reason=policy_reason,
        backend_name="wrapper",
        session_id=session_id,
        notify_text="",
        allow_session_grant=bool(session_id and allowance_key),
    )
    if not sent:
        _pending_requests.pop(request_id, None)
        return JSONResponse(
            {"approved": False, "error": "failed to send approval request to operator"},
            status_code=502,
        )

    # Determine timeout: global notification config, then env default.
    timeout = APPROVE_TIMEOUT_SECONDS
    if _notification_config is not None:
        timeout = _notification_config.timeout

    started_ts = time.monotonic()
    try:
        await asyncio.wait_for(pending.event.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        _pending_requests.pop(request_id, None)
        await _telegram_backend.edit_request_timeout(request_id)
        _missed = getattr(_telegram_backend, "notify_missed_approval", None)
        if _missed is not None:
            with contextlib.suppress(Exception):
                await _missed(
                    request_id=request_id,
                    tool_name=tool,
                    backend_name="wrapper",
                    timeout_seconds=timeout,
                )
        log.warning(
            "WRAPPER /approve %s AWAITING_APPROVAL (confirm, no operator answer in %ss, request %s)",
            tool, int(timeout), request_id[:8],
        )
        return JSONResponse(
            {
                "approved": False,
                "error": "approval timed out",
                "request_id": request_id,
                "retryable": True,
            },
            status_code=200,
        )

    _pending_requests.pop(request_id, None)

    if not pending.approved:
        return JSONResponse(
            {
                "approved": False,
                "error": "operator declined",
                "deny_reason": pending.deny_reason or "",
                "request_id": request_id,
            },
            status_code=200,
        )

    log.info("WRAPPER /approve %s APPROVED (request %s)", tool, request_id[:8])
    return JSONResponse({"approved": True, "request_id": request_id}, status_code=200)


async def main():
    backends = load_all_policies(POLICY_DIR)

    log.info("Loaded %d backends", len(backends))

    # Load global notification config
    global _notification_config, _telegram_backend
    _notification_config = load_notification_config(NOTIFICATION_CONFIG_PATH)
    if _notification_config and _notification_config.telegram_enabled:
        _telegram_backend = TelegramBackend(
            bot_token=_notification_config.telegram_bot_token,
            chat_id=_notification_config.telegram_chat_id,
            poll_interval=_notification_config.telegram_poll_interval,
        )
        log.info("Telegram notification backend enabled")

    http_host = os.environ.get("POLICY_PROXY_HOST", "0.0.0.0")
    http_port = int(os.environ.get("POLICY_PROXY_PORT", "8000"))
    transport = os.environ.get("POLICY_PROXY_TRANSPORT", "http")

    if transport == "stdio":
        # Fallback: single FastMCP with prefixed tools
        from mcp.server.fastmcp import FastMCP
        srv = FastMCP("mcp-gateway")
        for bc, rules in backends:
            pfx = f"{bc.name}_"
            try:
                tools, _ = await discover_from_backend(bc)
                for t in tools:
                    tn = t.name
                    dummy_status = BackendStatus(name=bc.name, healthy=False)
                    handler = make_policy_handler(bc, rules, tn, dummy_status)

                    tool_schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", None)
                    @srv.tool(name=f"{pfx}{tn}", description=t.description, inputSchema=tool_schema)
                    async def wrapped_handler(**kw):
                        return await handler(**kw)

                    log.info("Registered %s%s", pfx, tn)
            except Exception as e:
                log.warning("Could not connect to %s: %s", bc.name, e)
        await srv.run_stdio_async()
    else:
        # HTTP mode: each backend at its own path using MountedServer
        backend_statuses: List[BackendStatus] = []
        mounted_servers = []
        allowed_hosts = create_allowed_hosts(http_port)

        # Build backend config map for compound validation
        backend_config_map = {bc.name: bc for bc, _ in backends}

        for bc, rules in backends:
            path = bc.path or f"/mcp/{bc.name}"
            server = MountedServer(
                name=bc.name,
                port=http_port,
                allowed_hosts=allowed_hosts,
                prompt_proxy=lambda k, n: forward_prompts(bc, k, n),
            )

            status = BackendStatus(
                name=bc.name,
                server=server,
                config=bc,
                rules=rules,
            )

            # Discover tools from backend and register with policy enforcement
            try:
                await register_backend_tools(server, bc, rules, status)
            except Exception as e:
                status.healthy = False
                status.error = str(e)
                log.warning("Could not connect to %s: %s", bc.name, e)

            backend_statuses.append(status)
            mounted_servers.append(server)
            log.info("Mounted %s at %s (%s, %d tools)", bc.name, path,
                     "healthy" if status.healthy else "unhealthy", status.tools_count)

        # Load and create compound endpoints
        compounds_path = os.environ.get("COMPOUNDS_CONFIG", "/etc/mcp-gateways/compounds.yaml")

        # The telegram tools server is in-process: no transport, nothing to
        # discover and no policy file, so it is absent from backend_config_map.
        # Register it so load_compounds accepts a compound that lists it and
        # the compound tool loop below can find it.
        compound_backend_map = dict(backend_config_map)
        if _telegram_backend is not None:
            compound_backend_map["telegram"] = BackendConfig(name="telegram")
        # `mail` needs no special case any more: it arrives with backend_config_map
        # like every other backend, because it IS one now (policy file -> the
        # standalone mcp-mail service in the private contour).
        compounds = load_compounds(compounds_path, compound_backend_map)

        compound_statuses: List[CompoundStatus] = []
        compound_servers = []

        # Build backend status map for compound creation
        backend_status_map = {s.name: s for s in backend_statuses}

        # Synthetic BackendStatus for the telegram tools. Must land in the map
        # BEFORE the compound loop reads it: create_compound_server dispatches a
        # synthetic backend through telegram_mcp.forward().
        if _telegram_backend is not None:
            backend_status_map["telegram"] = telegram_mcp.attach_synthetic_backend(
                BackendStatus, BackendConfig, name="telegram")
            log.info("Telegram tools registered as a synthetic compound backend")

        for compound in compounds:
            try:
                compound_server, compound_status = await create_compound_server(
                    compound, backend_status_map, http_port, allowed_hosts
                )
                compound_statuses.append(compound_status)
                compound_servers.append(compound_server)
                log.info("Created compound '%s' at %s with %d tools",
                        compound.name, compound.path, compound_status.tools_count)
            except Exception as e:
                log.warning("Failed to create compound '%s': %s", compound.name, e)

        # Build routes: /health (with status tracking) + each backend + each compound
        all_routes = [
            Route("/health", endpoint=build_health_handler(backend_statuses)),
            Route("/approve", endpoint=approve_endpoint, methods=["POST"]),
        ]

        for path, server in zip(
            [bc.path or f"/mcp/{bc.name}" for bc, _ in backends],
            mounted_servers
        ):
            all_routes.append(Mount(path, app=server.get_app()))

        # Add compound routes
        for compound, server in zip(compounds, compound_servers):
            compound_app = server.get_app()
            # Apply permissive CORS to browser-facing compound endpoints only.
            if compound.cors:
                compound_app.add_middleware(CORSSupportMiddleware)
                log.info("Compound '%s': CORS middleware enabled", compound.name)
            all_routes.append(Mount(compound.path, app=compound_app))
            log.info("Mounted compound '%s' at %s", compound.name, compound.path)

        # Mount the telegram tools server (an in-process "virtual backend") BEFORE
        # Starlette construction: Router.__init__ copies the routes list, so a
        # Mount appended later (e.g. from inside lifespan) silently 404s. Its
        # StreamableHTTP session manager is started in lifespan() below, together
        # with the other mounted servers.
        # The /mcp/mail direct route needs no hand-mount either: a policy file
        # with backend.path == /mcp/mail is discovered and policy-wrapped by
        # the loop above, exactly like every other backend. The hand-mount
        # existed only because the tools were in-process.

        tg_server = None
        if _telegram_backend is not None:
            tg_server = MountedServer(
                name="telegram", port=http_port, allowed_hosts=allowed_hosts)
            telegram_mcp.install_telegram_tools(tg_server, _telegram_backend)
            all_routes.append(Mount("/mcp/telegram", app=tg_server.get_app()))
            log.info("Telegram tools mounted at /mcp/telegram")

        starlette_app = Starlette(routes=all_routes)
        starlette_app.add_middleware(ClientInfoMiddleware)

        @contextlib.asynccontextmanager
        async def lifespan(app):
            async with contextlib.AsyncExitStack() as stack:
                # Initialize _http_manager (StreamableHTTPSessionManager) for MountedServer
                # instances only. FastMCP browser compounds (_AppWrapper) manage their own
                # transport internally and don't need _http_manager.run().
                # tg_server may be None (telegram disabled) — the hasattr guard
                # skips it, same as FastMCP compound servers without one.
                # the mail backend dedicated server object is gone: /mcp/mail now
                # is one of mounted_servers now, because it arrives as a normal
                # upstream from config/policy/real/mail.yaml.
                for server in [*mounted_servers, *compound_servers, tg_server]:
                    if hasattr(server, "_http_manager"):
                        await stack.enter_async_context(server._http_manager.run())
                # Start discovery watchdog for unhealthy backends
                watchdog_task = asyncio.create_task(discovery_watchdog(backend_statuses))
                # Start Telegram polling if enabled
                telegram_poll_task = None
                if _telegram_backend is not None:
                    try:
                        telegram_poll_task = asyncio.create_task(_telegram_backend.poll_loop())
                        log.info("Telegram polling started")
                    except Exception:
                        # Startup wiring errors (e.g. signature drift between
                        # install_telegram_tools and TelegramBackend) must surface
                        # HERE with a clear message — not buried as the innermost
                        # exception of an ExceptionGroup raised by the MCP SDK's
                        # task group, which misleadingly points at upstream code.
                        log.exception("Telegram startup failed — check install_telegram_tools wiring")
                        await _telegram_backend.shutdown()
                        raise
                yield
                watchdog_task.cancel()
                try:
                    await watchdog_task
                except asyncio.CancelledError:
                    pass
                if telegram_poll_task is not None:
                    telegram_poll_task.cancel()
                    try:
                        await telegram_poll_task
                    except asyncio.CancelledError:
                        pass
                    await _telegram_backend.shutdown()

        starlette_app.router.lifespan_context = lifespan

        log.info("Starting on %s:%d with %d backends and %d compounds",
                http_host, http_port, len(backends), len(compounds))
        for s in backend_statuses:
            log.info("  %s -> %s (%s, %d tools)", s.name,
                     f"http://{http_host}:{http_port}/{s.name}",
                     "healthy" if s.healthy else "unhealthy", s.tools_count)
        for c in compounds:
            log.info("  compound '%s' -> %s (%d backends)", c.name,
                     f"http://{http_host}:{c.path}", len(c.backends))

        await uvicorn.Server(uvicorn.Config(starlette_app, host=http_host, port=http_port, log_level="warning")).serve()


if __name__ == "__main__":
    asyncio.run(main())
