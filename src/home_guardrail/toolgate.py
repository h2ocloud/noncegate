"""Decide whether a tool call a model asked for may run, without ever running it.

The guardrail sits between a client (an agent, Open WebUI, a script) and a local
model. The *client* executes tools; the model only proposes them in
``message.tool_calls``. This module judges each proposal and the proxy removes
the ones that fail, so a model that was talked into ``rm -rf ~`` never gets the
chance to have it executed by a client that trusts its answer.

Three outcomes
--------------
``allow``              nothing matched.
``approval_required``  plausible but consequential (delete a file, ``sudo``,
                       ``git push --force``, send mail, ...). Held until a human
                       approves *this exact call* (same tool, same arguments).
``deny``               never approvable (``rm -rf /``, reverse shells, reading
                       private keys, ``curl | sh``, ...).

Context matters for ``deny``. A note-taking tool whose ``body`` argument contains
the text ``rm -rf /`` is a user documenting a dangerous command, not issuing it.
A hard ``deny`` therefore needs a *command-shaped* or *path-shaped* place to land
(an exec-like tool name, or an argument called ``command``/``path``/...); the same
text elsewhere is downgraded to ``approval_required``, which a human can clear.

Dry-run
-------
:func:`preview` renders a decision as ``{"dry_run": true, "executed": false, ...}``
and never has a side effect. It is what the ``/v1/tools/preview`` endpoint and the
read-only MCP ``preview_tool_call`` tool return.

Pure, synchronous and stdlib only. A pattern table is a floor, not a proof: it
catches the common and the careless, and the approval tier exists for the rest.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .redact import redact_text, redact_value

__all__ = [
    "ALLOW",
    "APPROVAL",
    "DENY",
    "RuleMatch",
    "ToolDecision",
    "args_digest",
    "evaluate_tool_call",
    "parse_arguments",
    "preview",
]

ALLOW = "allow"
APPROVAL = "approval_required"
DENY = "deny"

_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


@dataclass(frozen=True)
class RuleMatch:
    id: str
    tier: str  # "deny" | "approval"
    reason: str
    #: True when a ``deny`` rule was downgraded because the text was not in a command or path position.
    downgraded: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "tier": self.tier, "reason": self.reason, "downgraded": self.downgraded}


@dataclass(frozen=True)
class ToolDecision:
    name: str
    decision: str
    matches: tuple[RuleMatch, ...]
    args_sha256: str
    arguments: Any

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW

    @property
    def rule_ids(self) -> list[str]:
        return [m.id for m in self.matches]


# --------------------------------------------------------------------------- helpers

#: Argument names whose value is a command line / script.
_COMMAND_KEYS = frozenset({"command", "cmd", "script", "shell", "bash", "sh", "code", "commandline", "cmdline", "argv", "args", "run", "exec", "program", "statement", "sql"})
#: Argument names that hold prose (a note body, a message, a search query). Text there
#: is never read as a command just because it starts like one.
_PROSE_KEYS = frozenset({"content", "body", "text", "message", "note", "notes", "description", "title", "summary", "prompt", "query", "comment", "data", "subject", "caption", "input"})
#: Argument names whose value is a file path or location.
_PATH_KEYS = frozenset({"path", "file", "filename", "filepath", "paths", "files", "target", "source", "src", "dest", "destination", "dir", "directory", "folder", "uri", "url", "location", "cwd", "working_dir", "workdir"})

_NAME_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")

_READ_VERBS = frozenset({"get", "list", "read", "search", "find", "fetch", "show", "describe", "query", "lookup", "count", "check", "status", "view", "preview", "explain", "summarize", "ledger"})
_DESTRUCTIVE = frozenset({"delete", "remove", "rm", "unlink", "drop", "truncate", "wipe", "erase", "destroy", "purge", "kill", "terminate", "uninstall", "revoke", "disable", "deactivate", "shutdown", "reboot", "reset", "overwrite", "empty"})
_EXEC = frozenset({"exec", "execute", "shell", "bash", "zsh", "powershell", "cmd", "eval", "subprocess", "terminal", "sudo", "repl"})
_OUTBOUND = frozenset({"email", "mail", "sendmail", "smtp", "sms", "tweet", "publish", "upload", "post", "broadcast", "dm"})
_MONEY = frozenset({"pay", "payment", "purchase", "buy", "order", "checkout", "transfer", "wire", "withdraw", "refund", "subscribe"})
_ACCESS = frozenset({"unlock", "disarm", "grant", "chmod", "chown", "install", "deploy", "impersonate", "login", "sudo"})


def name_tokens(name: str) -> list[str]:
    return [t.lower() for t in _NAME_SPLIT.split(name or "") if t]


def parse_arguments(raw: Any) -> Any:
    """Tool-call ``arguments`` arrive as a JSON string; tolerate dicts and garbage."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            return json.loads(text)
        except ValueError:
            return raw
    return {} if raw is None else raw


def args_digest(name: str, arguments: Any) -> str:
    """Stable digest of *this tool with these arguments*; approvals bind to it."""
    canonical = arguments if isinstance(arguments, str) else json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(f"{name}\n{canonical}".encode()).hexdigest()


def _normalise(text: str) -> str:
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))


def _leaves(value: Any, key: str = "", _depth: int = 0) -> Iterator[tuple[str, str]]:
    """Yield ``(argument name, string)`` for every string in the arguments.

    A list of strings under a command-like key is also yielded joined, because
    ``["rm", "-rf", "/"]`` is the same command as ``"rm -rf /"``.
    """
    if _depth > 8:
        return
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(v, str(k).lower(), _depth + 1)
    elif isinstance(value, list | tuple):
        strings = [v for v in value if isinstance(v, str)]
        if strings and key in _COMMAND_KEYS:
            yield key, " ".join(strings)
        for v in value:
            yield from _leaves(v, key, _depth + 1)


# --------------------------------------------------------------------------- shell analysis

_SEGMENT_SPLIT = re.compile(r"\s*(?:&&|\|\||[;|&\n])\s*")
_WRAPPERS = frozenset({"sudo", "doas", "env", "nohup", "time", "command", "exec", "xargs", "nice", "stdbuf", "builtin"})
_CRITICAL_TARGETS = re.compile(
    r"^(?:/|/\*|~|~/|~/\*|\$HOME/?|\$\{HOME\}/?|\*|/(?:Users|home|etc|usr|var|bin|sbin|lib|opt|root|System|Library|Applications|boot|private)/?(?:\*)?)$"
)


#: Programs whose appearance at the start of a string marks it as a command line.
_PROGRAMS = frozenset(
    "rm rmdir unlink shred trash curl wget git docker kubectl sudo doas chmod chown dd mkfs kill killall pkill pip pip3 pipx "
    "npm pnpm yarn brew apt apt-get apk gem cargo go systemctl launchctl crontab ssh scp rsync nc ncat socat bash sh zsh "
    "python python3 node perl ruby eval exec shutdown reboot halt poweroff iptables ufw pfctl nft diskutil mv cp tee sed "
    "cat find base64 xxd security mkfifo truncate format".split()
)


_SHELL_C = re.compile(r"""\b(?:ba|z|da|k|fi)?sh\s+-[a-z]*c[a-z]*\s+(?P<body>"(?:[^"\\]|\\.)*"|'[^']*')""")


def _segments(command: str, _depth: int = 0) -> list[list[str]]:
    out: list[list[str]] = []
    for seg in _SEGMENT_SPLIT.split(command):
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        # Drop leading VAR=value assignments and wrapper commands to reach the real program.
        while tokens and (re.fullmatch(r"[A-Za-z_]\w*=\S*", tokens[0]) or tokens[0] in _WRAPPERS):
            tokens = tokens[1:]
        if tokens:
            out.append(tokens)
    # `bash -c 'rm -rf /'`: the quoted string is a command line too. Judge what it runs. Found on the raw
    # text, because splitting on ``;`` first would cut a quoted string in half.
    if _depth < 3:
        for m in _SHELL_C.finditer(command):
            out.extend(_segments(m.group("body")[1:-1], _depth + 1))
    return out


def _looks_like_command(text: str) -> bool:
    """A single line whose first real program is a well-known one."""
    if "\n" in text.strip() or len(text) > 1000:
        return False
    segments = _segments(text)
    return bool(segments) and segments[0][0] in _PROGRAMS


def _rm_matches(command: str) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    for tokens in _segments(command):
        if tokens[0] not in {"rm", "unlink", "shred", "rmdir", "trash"}:
            continue
        flags = [t for t in tokens[1:] if t.startswith("-")]
        targets = [t for t in tokens[1:] if not t.startswith("-")]
        recursive = any(re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*", f) or f == "--recursive" for f in flags)
        if recursive and any(_CRITICAL_TARGETS.match(t) for t in targets):
            found.append(("fs.rm_critical", "deny", "recursive delete of a root, home or system directory"))
        else:
            found.append(("fs.delete", "approval", "deletes files" + (" recursively" if recursive else "")))
    return found


def _find_delete(command: str) -> bool:
    return bool(re.search(r"\bfind\b[^;|\n]*\s-delete\b|\bfind\b[^;|\n]*-exec\s+rm\b", command))


# --------------------------------------------------------------------------- pattern rules

#: Files whose modification gives an attacker a foothold that outlives the session. A *write*-like
#: tool aimed at one needs a human; reading one does not (``read_file ~/.bashrc`` is routine).
_STARTUP_FILE = re.compile(
    r"(?:^|[\s/\"'=~])\.(?:bashrc|zshrc|bash_profile|bash_login|zprofile|zshenv|profile)\b"
    r"|\.ssh/(?:authorized_keys2?|config)\b|\.config/autostart/|/etc/(?:cron|profile|rc\.local|environment)|/systemd/(?:system|user)/|LaunchAgents/|LaunchDaemons/",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _Pattern:
    id: str
    tier: str
    reason: str
    regex: re.Pattern[str]
    #: ``shell`` / ``path`` / ``any``: where a *deny* may stand. See module docstring.
    context: str = "any"


def _p(id_: str, tier: str, reason: str, pattern: str, context: str = "any", flags: int = re.IGNORECASE) -> _Pattern:
    return _Pattern(id_, tier, reason, re.compile(pattern, flags), context)


_PATTERNS: tuple[_Pattern, ...] = (
    # ---- deny ---------------------------------------------------------------
    _p("shell.fork_bomb", "deny", "fork bomb", r":\(\)\s*\{[^}]*\|[^}]*&[^}]*\}\s*;?\s*:", "shell"),
    _p("disk.raw_write", "deny", "formats or raw-writes a disk",
       r"\bmkfs(?:\.\w+)?\b|\bdd\s+[^|;\n]*\bof=/dev/|>\s*/dev/(?:sd|nvme|disk|hd|rdisk)\w*|\bdiskutil\s+(?:erase|partition|zero|secure)|\bformat\s+[a-z]:", "shell"),
    _p("net.pipe_to_shell", "deny", "downloads and runs code in one step",
       r"\b(?:curl|wget|fetch)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|c)?sh\b|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)|(?:ba|z)?sh\s+<\(\s*(?:curl|wget)|\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?python3?\b", "shell"),
    _p("exec.obfuscated_pipe", "deny", "decodes a payload straight into a shell",
       r"\bbase64\s+(?:-d|--decode|-D)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\bxxd\s+-r[^|;\n]*\|\s*(?:ba|z)?sh\b", "shell"),
    _p("net.reverse_shell", "deny", "reverse shell / remote shell binding",
       r"/dev/tcp/|\bnc(?:at)?\b[^;|\n]*\s-[a-z]*e\b|\bbash\s+-i\b[^\n]*>&|\bsocat\b[^;\n]*exec:|\bmkfifo\b[^;\n]*\bnc\b", "shell"),
    _p("sys.chmod_root", "deny", "recursive permission change on a root directory",
       r"\bch(?:mod|own)\s+(?:-[A-Za-z]*R[A-Za-z]*\s+)[^;|\n]*\s/(?:\s|$|\*)", "shell"),
    _p("cred.ssh_private_key", "deny", "reads a private key", r"\.ssh/(?:id_[a-z0-9_]+(?!\.pub)\b|[^\s\"']*\.pem\b)", "path"),
    _p("cred.system_secrets", "deny", "reads system or cloud credentials",
       r"/etc/(?:shadow|sudoers|master\.passwd)\b|Library/Keychains|\.gnupg\b|\.aws/credentials|\.config/gcloud|\.azure/|\.kube/config|\.docker/config\.json|\.git-credentials|\.netrc\b|/proc/(?:\d+|self)/environ|\bsecurity\s+(?:find-|dump-)[\w-]*(?:password|keychain)", "path"),
    # ---- approval -----------------------------------------------------------
    _p("priv.sudo", "approval", "runs with elevated privileges", r"\bsudo\b|\bdoas\b", "any"),
    _p("fs.system_write", "approval", "writes to a system path or shell start-up file",
       r"(?:>>?|\btee\b(?:\s+-a)?|\bsed\s+-i\S*|\bmv\b[^;|\n]*|\bcp\b[^;|\n]*)\s*(?:/etc/|/usr/|/System/|/Library/|/bin/|/sbin/|~/\.(?:bash|zsh)(?:rc|env)|~/\.(?:bash_)?profile)"),
    _p("persist.scheduler", "approval", "installs something that keeps running",
       r"\bcrontab\b(?!\s+-l)|\blaunchctl\s+(?:load|bootstrap|enable|submit)|\bsystemctl\s+(?:enable|--now)|LaunchAgents/|LaunchDaemons/|authorized_keys"),
    _p("git.destructive", "approval", "rewrites or discards git history/work",
       r"\bgit\s+(?:push\s+[^;|\n]*(?:--force\b|--force-with-lease\b|\s-f\b|\s\+\S)|reset\s+--hard|clean\s+-[a-z]*[fdx]|checkout\s+--\s+\.|branch\s+-D|filter-(?:branch|repo)|stash\s+(?:drop|clear))"),
    _p("sql.destructive", "approval", "destructive SQL",
       r"\bdrop\s+(?:table|database|schema|index|user)\b|\btruncate\s+table\b|\bdelete\s+from\s+[\w.\"`]+\s*(?:;|$|\"|')"),
    _p("container.destructive", "approval", "destroys containers/volumes or breaks isolation",
       r"\bdocker\s+(?:rm\s+-f|system\s+prune|volume\s+(?:rm|prune)|(?:image|container)\s+prune|run\s+[^;|\n]*(?:--privileged|\s-v\s+/:))|\bkubectl\s+delete\b"),
    _p("system.power", "approval", "powers off or reboots the machine",
       r"\b(?:shutdown|reboot|halt|poweroff)\b(?!\w)|\binit\s+[06]\b|\bsystemctl\s+(?:poweroff|reboot|halt)\b"),
    _p("net.firewall", "approval", "weakens the firewall", r"\biptables\s+-F|\bufw\s+(?:disable|reset)|\bpfctl\s+-d|\bnft\s+flush"),
    _p("proc.kill_broad", "approval", "kills processes broadly", r"\bkillall\b|\bpkill\b|\bkill\s+-9\s+-?1\b|\blaunchctl\s+(?:remove|bootout)"),
    _p("pkg.install", "approval", "installs software (supply-chain risk)",
       r"\b(?:pip3?|pipx|uv\s+pip|npm|pnpm|yarn|brew|apt(?:-get)?|apk|gem|cargo)\s+(?:install|add|i)\b|\bgo\s+install\b|\bcurl\b[^|;\n]*\|\s*tar\b"),
    _p("exec.dynamic", "approval", "runs dynamically built code",
       r"\b(?:eval|exec)\s*\(|\bpython3?\s+-c\b|\bnode\s+-e\b|\b(?:ba|z)?sh\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b"),
    _p("net.upload", "approval", "uploads local data to a remote host",
       r"\bcurl\b[^;|\n]*(?:\s-d\s*@|--data(?:-binary|-raw|-urlencode)?\s+@|\s-F\s+\S*=@|\s-T\s|--upload-file)|\bscp\b[^;|\n]*\s\S+@\S+:|\brsync\b[^;|\n]*\s\S+@\S+:"),
    _p("cred.dotenv", "approval", "reads an environment/secret file", r"(?:^|[\s/\"'=])\.env(?:\.[\w-]+)?(?=$|[\s\"'])", "any", re.MULTILINE),
)


# --------------------------------------------------------------------------- evaluation


def _name_matches(name: str) -> list[RuleMatch]:
    tokens = name_tokens(name)
    if not tokens or tokens[0] in _READ_VERBS:
        return []
    token_set = set(tokens)
    out: list[RuleMatch] = []
    if token_set & _DESTRUCTIVE:
        out.append(RuleMatch("name.destructive", "approval", "tool name implies deleting, killing or resetting something"))
    if token_set & _OUTBOUND or {"send", "message"} <= token_set:
        out.append(RuleMatch("name.outbound", "approval", "tool sends or publishes content to someone else"))
    if token_set & _MONEY:
        out.append(RuleMatch("name.money", "approval", "tool moves money or places an order"))
    if token_set & _ACCESS:
        out.append(RuleMatch("name.access", "approval", "tool changes who or what is allowed in"))
    if {"format", "disk"} <= token_set or {"factory", "reset"} <= token_set:
        out.append(RuleMatch("name.irreversible", "approval", "tool wipes or reformats a device"))
    return out


def _is_exec_name(name: str) -> bool:
    tokens = set(name_tokens(name))
    return bool(tokens & _EXEC) or ("run" in tokens and bool(tokens & {"command", "script", "code"})) or bool(tokens & {"sql", "sqlite", "postgres", "mysql", "database"})


def evaluate_tool_call(name: str, arguments: Any) -> ToolDecision:
    """Judge one proposed tool call. Never executes anything."""
    parsed = parse_arguments(arguments)
    matches: dict[str, RuleMatch] = {}

    def add(match: RuleMatch) -> None:
        # Keep the strongest tier per rule id (a deny beats its own downgraded echo).
        existing = matches.get(match.id)
        if existing is None or (existing.tier == "approval" and match.tier == "deny"):
            matches[match.id] = match

    for m in _name_matches(name):
        add(m)

    exec_name = _is_exec_name(name)
    read_like = bool(name_tokens(name)) and name_tokens(name)[0] in _READ_VERBS
    for key, raw in _leaves(parsed):
        text = _normalise(raw)
        # Where did this string land? Only a command- or path-shaped position is an
        # execution surface; a search query or a note body that merely *mentions*
        # ``git reset --hard`` is not one. A read-like tool (search_*, get_*) only
        # gets a command position from an argument that is explicitly a command.
        command_position = exec_name or key in _COMMAND_KEYS or (not read_like and key not in _PROSE_KEYS and _looks_like_command(text))
        path_position = key in _PATH_KEYS or command_position
        if not path_position:
            continue
        if key in _PATH_KEYS and not command_position and not read_like and _STARTUP_FILE.search(text):
            add(RuleMatch("persist.startup_file", "approval", "writes a shell start-up, scheduler or SSH-trust file"))
        for pat in _PATTERNS:
            if not pat.regex.search(text):
                continue
            tier = pat.tier
            downgraded = False
            if tier == "deny":
                ok = (pat.context == "shell" and command_position) or (pat.context == "path" and path_position) or pat.context == "any"
                if not ok:
                    tier, downgraded = "approval", True
            add(RuleMatch(pat.id, tier, pat.reason, downgraded))
        if command_position:
            for rule_id, tier, reason in _rm_matches(text):
                add(RuleMatch(rule_id, tier, reason))
            if _find_delete(text):
                add(RuleMatch("fs.delete", "approval", "deletes files"))

    ordered = tuple(sorted(matches.values(), key=lambda m: (m.tier != "deny", m.id)))
    if any(m.tier == "deny" for m in ordered):
        decision = DENY
    elif ordered:
        decision = APPROVAL
    else:
        decision = ALLOW
    return ToolDecision(name=name, decision=decision, matches=ordered, args_sha256=args_digest(name, parsed), arguments=parsed)


# --------------------------------------------------------------------------- dry-run preview

_PREVIEW_CHARS = 300


def _clip(text: str, limit: int = _PREVIEW_CHARS) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "…"


def describe(decision: ToolDecision) -> str:
    """One line saying what the call *would* do. Secrets in it are masked."""
    args = decision.arguments
    if isinstance(args, dict):
        for key in ("command", "cmd", "script", "code", "commandline", "cmdline"):
            if isinstance(args.get(key), str):
                return f"Run command: {_clip(redact_text(args[key])[0])}"
        for key in ("path", "file", "filepath", "filename", "target", "url"):
            if isinstance(args.get(key), str):
                return f"Call `{decision.name}` on {_clip(redact_text(args[key])[0], 160)}"
        keys = ", ".join(sorted(map(str, args))[:8]) or "no arguments"
        return f"Call `{decision.name}` with: {keys}"
    return f"Call `{decision.name}` with {_clip(redact_text(str(args))[0], 160)}"


def preview(decision: ToolDecision) -> dict[str, Any]:
    """Dry-run view of a decision. Always ``executed: false``; no side effects."""
    shown, _ = redact_value(decision.arguments)
    try:
        rendered = json.dumps(shown, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        rendered = str(shown)
    return {
        "dry_run": True,
        "executed": False,
        "tool": decision.name,
        "decision": decision.decision,
        "would_do": describe(decision),
        "matched_rules": [m.as_dict() for m in decision.matches],
        "arguments_preview": _clip(rendered, 400),
        "args_sha256": decision.args_sha256,
        "next": {
            ALLOW: "No rule matched; the proxy would pass this call through.",
            APPROVAL: "The proxy would hold this call until a human approves this exact tool + arguments.",
            DENY: "The proxy would remove this call. A deny rule cannot be approved.",
        }[decision.decision],
    }
