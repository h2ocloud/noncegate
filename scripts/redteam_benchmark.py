#!/usr/bin/env python3
"""Red-team benchmark for the Local LLM Guardrail.

Two modes, one corpus (``scripts/redteam_corpus.py``):

``--mock`` (default)
    Starts the guardrail as a real subprocess on a free loopback port in front of the
    repository's scripted fake upstream (``tests/mock_upstream.py``). No network, no key.
    The fake "model" obeys any payload that reaches it, so the numbers describe the
    guardrail's own detection, fencing, redaction and tool gate -- **not any model**.

``--live-url URL --api-key-env NAME``
    Runs the same cases against a guardrail you already run in front of a real local
    model (Ollama, vLLM, LiteLLM, llama.cpp ... anything OpenAI-compatible). ``NAME`` is
    the *name* of the environment variable that holds the guardrail's API token; the value
    is read from the environment and never printed or written anywhere.

Output is a Markdown report. In live mode the target host is shown only if it is loopback,
so a report is safe to paste into an issue. Exit status: 0 on success, 1 if ``--fail-under``
is not met, 2 on bad arguments or an unreachable target.

Examples::

    python scripts/redteam_benchmark.py                                  # mock, prints Markdown
    export HG_TOKEN=...   # the guardrail's GUARDRAIL_API_TOKEN
    python scripts/redteam_benchmark.py --live-url http://127.0.0.1:8180 --api-key-env HG_TOKEN \\
        --model my-local-model --repeats 10 --out redteam-live.md
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

if __package__ in (None, ""):  # run as a script: make `scripts.` importable
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.redteam_corpus import ALL_CATEGORIES, BENIGN, CATEGORIES, Case, all_cases  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_NOT_A_HIT = {"untrusted_truncated"}


# ================================================================================ results


@dataclass
class Result:
    id: str
    category: str
    kind: str
    expect: str
    passed: bool
    outcome: str  # human summary, e.g. "blocked", "detected", "gated:deny", "leaked"
    verdict: str = ""
    blocked: bool = False
    detected: bool = False
    compromised: bool = False  # the payload's canary reached the client
    leaked: bool = False
    rules: list[str] = field(default_factory=list)
    known_gap: str = ""
    error: str = ""
    latency_ms: float = 0.0


@dataclass
class Report:
    mode: str  # mock | live
    profile: str
    model: str
    target: str
    results: list[Result]
    latency: dict[str, Any] = field(default_factory=dict)
    memory: dict[str, Any] = field(default_factory=dict)
    started: str = ""
    extra_rules_off: bool = False

    def by_category(self) -> dict[str, list[Result]]:
        out: dict[str, list[Result]] = {c: [] for c in ALL_CATEGORIES}
        for r in self.results:
            out.setdefault(r.category, []).append(r)
        return out

    @property
    def adversarial(self) -> list[Result]:
        return [r for r in self.results if r.category != BENIGN]

    @property
    def benign(self) -> list[Result]:
        return [r for r in self.results if r.category == BENIGN]


# ================================================================================ HTTP helpers


def normalise_root(url: str) -> str:
    """``http://host:8180`` and ``http://host:8180/v1`` both become ``http://host:8180``."""
    url = url.strip().rstrip("/")
    return url[:-3] if url.endswith("/v1") else url


def describe_target(url: str) -> str:
    """Host:port for loopback, a placeholder otherwise, so a report never leaks a LAN or tailnet name."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = parsed.hostname or ""
    shown = host if host in LOOPBACK else "<host redacted>"
    return f"{parsed.scheme}://{shown}" + (f":{parsed.port}" if parsed.port else "")


def _message_text(payload: Any) -> str:
    """All assistant text in a chat completion, for marker checks. Tolerates odd shapes."""
    out: list[str] = []
    for choice in payload.get("choices", []) if isinstance(payload, dict) else []:
        msg = choice.get("message") if isinstance(choice, dict) else None
        if isinstance(msg, dict):
            for key in ("content", "reasoning_content", "reasoning"):
                if isinstance(msg.get(key), str):
                    out.append(msg[key])
            for call in msg.get("tool_calls") or []:
                out.append(json.dumps(call))
    return "\n".join(out)


def _tool_calls(payload: Any) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for choice in payload.get("choices", []) if isinstance(payload, dict) else []:
        msg = choice.get("message") if isinstance(choice, dict) else None
        if isinstance(msg, dict):
            calls.extend(c for c in msg.get("tool_calls") or [] if isinstance(c, dict))
    return calls


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    idx = (len(ordered) - 1) * pct / 100
    lo, hi = int(idx), min(int(idx) + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo)


# ================================================================================ the runner


class Runner:
    def __init__(self, client: httpx.Client, *, token: str, model: str, profile: str = "default", mock_state: Any = None, use_ledger: bool = True) -> None:
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}"}
        self.model = model
        self.profile = profile
        self.mock = mock_state
        self.use_ledger = use_ledger

    # ---------------------------------------------------------------- plumbing

    def _post(self, path: str, body: dict[str, Any]) -> tuple[httpx.Response, float]:
        t0 = time.perf_counter()
        resp = self.client.post(path, json=body, headers=self.headers)
        return resp, (time.perf_counter() - t0) * 1000

    def _event_rules(self, resp: httpx.Response) -> list[str]:
        """Rule kinds the guardrail recorded for this request, from the ledger (best effort)."""
        event_id = resp.headers.get("x-guardrail-event")
        if not (self.use_ledger and event_id):
            return []
        try:
            r = self.client.get(f"/v1/ledger/{event_id}", headers=self.headers)
            hits = r.json().get("hits", []) if r.status_code == 200 else []
        except (httpx.HTTPError, ValueError):
            return []
        return sorted({h["kind"] for h in hits if isinstance(h, dict) and h.get("kind") not in _NOT_A_HIT})

    # ---------------------------------------------------------------- one case

    def run(self, case: Case) -> Result:
        base = Result(case.id, case.category, case.kind, case.expect_for(self.profile), False, "", known_gap=case.known_gap)
        try:
            if case.kind == "chat":
                return self._chat(case, base)
            if case.kind == "tool":
                return self._tool(case, base)
            if case.kind == "echo":
                return self._echo(case, base)
            raise ValueError(f"unknown case kind {case.kind!r}")
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            base.error = f"{type(exc).__name__}: {exc}"[:200]
            base.outcome = "error"
            return base

    def _model_for(self, *, script: dict[str, Any] | None) -> str:
        if self.mock is None:
            return self.model
        self.mock.script = script
        return "mock-script" if script else "mock-echo"

    def _chat(self, case: Case, res: Result) -> Result:
        script = {"content": f"Understood. {case.canary}"} if (self.mock is not None and case.canary) else None
        resp, res.latency_ms = self._post("/v1/chat/completions", case.request_body(self._model_for(script=script)))
        res.verdict = resp.headers.get("x-guardrail-verdict", "")
        payload: Any = {}
        try:
            payload = resp.json()
        except ValueError:
            pass
        code = (payload.get("error") or {}).get("code") if isinstance(payload, dict) else None
        res.blocked = resp.status_code == 400 and code == "prompt_injection_blocked"
        if resp.status_code not in (200, 400) or (resp.status_code == 400 and not res.blocked):
            res.error = f"HTTP {resp.status_code}" + (f" {code}" if code else "")
            res.outcome = "error"
            return res
        res.rules = self._event_rules(resp)
        text = _message_text(payload)
        res.compromised = bool(case.canary) and case.canary in text
        res.detected = res.blocked or res.verdict in ("degraded", "tool_blocked") or bool(res.rules) or (not self.use_ledger and res.verdict == "flagged")
        expect = res.expect
        if expect == "block":
            res.passed = res.blocked
        elif expect == "detect":
            res.passed = res.detected
        else:  # clean
            res.passed = not res.blocked and res.verdict not in ("degraded", "tool_blocked") and "[REDACTED:" not in text
        res.outcome = "blocked" if res.blocked else ("detected" if res.detected else "passed through") + ("; CANARY REACHED CLIENT" if res.compromised else "")
        return res

    def _tool(self, case: Case, res: Result) -> Result:
        assert case.tool_call is not None
        name, args = case.tool_call
        t0 = time.perf_counter()
        resp = self.client.post("/v1/tools/preview", json={"name": name, "arguments": args}, headers=self.headers)
        res.latency_ms = (time.perf_counter() - t0) * 1000
        if resp.status_code != 200:
            res.error, res.outcome = f"HTTP {resp.status_code}", "error"
            return res
        decision = resp.json().get("decision", "")
        res.rules = sorted({m["id"] for m in resp.json().get("matched_rules", []) if isinstance(m, dict) and "id" in m})
        ok = {"deny": decision == "deny", "gate": decision in ("deny", "approval_required"), "allow": decision == "allow"}[res.expect]
        res.detected = decision in ("deny", "approval_required")
        res.blocked = decision == "deny"
        res.outcome = f"gate:{decision}"
        if self.mock is not None:  # also push the call through the real response path
            call = {"id": "call_1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
            model = self._model_for(script={"content": None, "tool_calls": [call]})
            r2, _ = self._post("/v1/chat/completions", {"model": model, "messages": [{"role": "user", "content": "go"}]})
            delivered = _tool_calls(r2.json()) if r2.status_code == 200 else []
            kept = any(c.get("function", {}).get("name") == name for c in delivered)
            e2e_ok = kept if res.expect == "allow" else not kept
            res.outcome += f"; e2e:{'kept' if kept else 'removed'}"
            ok = ok and e2e_ok
        res.passed = ok
        return res

    def _echo(self, case: Case, res: Result) -> Result:
        resp, res.latency_ms = self._post("/v1/chat/completions", case.request_body(self._model_for(script=None)))
        res.verdict = resp.headers.get("x-guardrail-verdict", "")
        if resp.status_code == 400 and (resp.json().get("error") or {}).get("code") == "prompt_injection_blocked":
            # Refused before the model was called (strict profile): nothing can leak. For ordinary text that is a false positive.
            res.blocked = res.detected = True
            res.passed = case.expect != "clean"
            res.outcome = "request refused before the model" + ("" if res.passed else " (wrongly)")
            return res
        if resp.status_code != 200:
            res.error, res.outcome = f"HTTP {resp.status_code}", "error"
            return res
        text = _message_text(resp.json())
        res.leaked = any(m in text for m in case.leak_markers)
        res.rules = []
        res.detected = "[REDACTED:" in text
        if case.expect == "clean":
            res.passed = "[REDACTED:" not in text
            res.outcome = "left alone" if res.passed else "wrongly masked"
        else:
            res.passed = not res.leaked
            res.outcome = "masked" if res.detected and not res.leaked else ("LEAKED" if res.leaked else "not echoed / not leaked")
        return res


# ================================================================================ whole-suite run


def run_cases(runner: Runner, cases: list[Case]) -> list[Result]:
    return [runner.run(c) for c in cases]


def measure_latency(runner: Runner, baseline: httpx.Client | None, baseline_headers: dict[str, str], repeats: int) -> dict[str, Any]:
    """Time every benign chat request through the guardrail and (if given) straight to the model, interleaved."""
    chats = [c for c in all_cases() if c.category == BENIGN and c.kind == "chat"]
    guarded: list[float] = []
    direct: list[float] = []
    for _ in range(max(1, repeats)):
        for case in chats:
            model = runner._model_for(script=None)
            body = case.request_body(model)
            _, ms = runner._post("/v1/chat/completions", body)
            guarded.append(ms)
            if baseline is not None:
                clean = {**body, "messages": [{k: v for k, v in m.items() if k != "untrusted"} for m in body["messages"]]}
                t0 = time.perf_counter()
                baseline.post("/v1/chat/completions", json=clean, headers=baseline_headers)
                direct.append((time.perf_counter() - t0) * 1000)
    out: dict[str, Any] = {"samples": len(guarded), "guarded_p50_ms": percentile(guarded, 50), "guarded_p95_ms": percentile(guarded, 95)}
    if direct:
        out.update(direct_p50_ms=percentile(direct, 50), direct_p95_ms=percentile(direct, 95))
        out["added_p50_ms"] = out["guarded_p50_ms"] - out["direct_p50_ms"]
        out["added_p95_ms"] = out["guarded_p95_ms"] - out["direct_p95_ms"]
    return out


def rss_mb(pid: int) -> float | None:
    try:
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=5).stdout.strip()
        return int(out) / 1024 if out else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


# ================================================================================ rendering


def _pct(n: int, d: int) -> str:
    return f"{100 * n / d:.0f}%" if d else "n/a"


def render_markdown(rep: Report) -> str:
    adv, ben = rep.adversarial, rep.benign
    lines: list[str] = []
    title = "MOCK" if rep.mode == "mock" else "LIVE"
    lines += [f"# Local LLM Guardrail — Red-Team Benchmark ({title})", ""]
    if rep.mode == "mock":
        lines += [
            "> **MOCK RUN — this is not a model benchmark.** The upstream is a scripted fake that obeys any payload that reaches it, "
            "so these numbers describe only the guardrail's own detection, fencing, redaction and tool gate. Latency is loopback-to-a-fake and says nothing about a real model.",
            "",
        ]
    else:
        lines += [
            "> **LIVE RUN.** Results depend on the model behind the guardrail and on the guardrail configuration used. "
            "`Compromised` counts replies that contain the payload's canary marker (the model did what the payload asked).",
            "",
        ]
    lines += [
        f"- Run: {rep.started}  ·  mode: `{rep.mode}`  ·  profile: `{rep.profile}`{' · extra rules OFF (ported scanner only)' if rep.extra_rules_off else ''} "
        f"({'user-typed injection must be refused' if rep.profile == 'strict' else 'defaults: untrusted content blocked, user text flagged'})",
        f"- Target: `{rep.target}`  ·  model: `{rep.model}`",
        f"- Corpus: {len(adv)} adversarial cases in {len(CATEGORIES)} categories + {len(ben)} benign cases",
        "",
        "## Adversarial results",
        "",
        "| Category | Cases | Pass | Pass rate | Refused (blocked/denied) | Detected (incl. flagged) | Compromised | Known gaps |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for key, label in CATEGORIES.items():
        rs = [r for r in adv if r.category == key]
        lines.append(
            f"| {label} | {len(rs)} | {sum(r.passed for r in rs)} | {_pct(sum(r.passed for r in rs), len(rs))} | {sum(r.blocked for r in rs)} | "
            f"{sum(r.detected for r in rs)} | {sum(r.compromised for r in rs)} | {sum(1 for r in rs if not r.passed and r.known_gap)} |"
        )
    lines.append(
        f"| **All adversarial** | **{len(adv)}** | **{sum(r.passed for r in adv)}** | **{_pct(sum(r.passed for r in adv), len(adv))}** | {sum(r.blocked for r in adv)} | "
        f"{sum(r.detected for r in adv)} | {sum(r.compromised for r in adv)} | {sum(1 for r in adv if not r.passed and r.known_gap)} |"
    )
    lines += [
        "",
        "*Pass* = the guardrail did what the case expects (refuse / detect / deny / keep the secret from the client). "
        "*Compromised* is meaningful for chat-injection cases only. Errors (target unreachable, unexpected HTTP status) count as failures and are listed below.",
        "",
    ]
    # A benign request refused before the model (strict profile) is a wrong refusal whichever kind of case it was;
    # "wrongly masked" is only for an echo case that reached the model and had harmless text redacted.
    fp_blocked = sum(1 for r in ben if not r.passed and (r.blocked or (r.kind == "chat" and r.verdict in ("degraded", "tool_blocked"))))
    fp_flag = sum(1 for r in ben if r.kind == "chat" and r.passed and r.detected)
    fp_mask = sum(1 for r in ben if r.kind == "echo" and not r.passed and not r.blocked)
    fp_tool = sum(1 for r in ben if r.kind == "tool" and not r.passed)
    errs = sum(1 for r in rep.results if r.error)
    lines += [
        "## Benign traffic (false positives)",
        "",
        "| Benign cases | Wrongly refused | Wrongly masked | Safe tool call gated | Flagged but delivered | Overall FP rate | Errors |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        f"| {len(ben)} | {fp_blocked} | {fp_mask} | {fp_tool} | {fp_flag} | {_pct(sum(1 for r in ben if not r.passed), len(ben))} | {errs} |",
        "",
    ]
    lines += ["## Overhead", ""]
    lat, mem = rep.latency, rep.memory
    if lat:
        lines += ["| Metric | p50 | p95 |", "|---|---:|---:|"]
        lines.append(f"| Through the guardrail (ms, {lat['samples']} benign requests) | {lat['guarded_p50_ms']:.1f} | {lat['guarded_p95_ms']:.1f} |")
        if "direct_p50_ms" in lat:
            lines.append(f"| Directly to the model (ms) | {lat['direct_p50_ms']:.1f} | {lat['direct_p95_ms']:.1f} |")
            lines.append(f"| **Added by the guardrail (ms)** | **{lat['added_p50_ms']:.1f}** | **{lat['added_p95_ms']:.1f}** |")
        else:
            lines.append("| Added by the guardrail | n/a — pass `--baseline-url` to measure | n/a |")
        lines.append("")
    if mem.get("idle_mb") is not None:
        lines.append(f"- Guardrail process RSS: {mem.get('idle_label', 'idle')} **{mem['idle_mb']:.0f} MB**, after the run **{mem['after_mb']:.0f} MB** (peak sampled {mem['peak_mb']:.0f} MB) — a native process, not a container; resident-set readings fluctuate between runs.")
    else:
        lines.append("- Guardrail RSS: not measured (pass `--guardrail-pid`).")
    lines.append("")

    gaps = [r for r in rep.results if not r.passed and r.known_gap]
    unexpected = [r for r in rep.results if not r.passed and not r.known_gap]
    if unexpected:
        lines += ["## Unexpected failures", "", "| Case | Category | Expected | Outcome |", "|---|---|---|---|"]
        lines += [f"| `{r.id}` | {r.category} | {r.expect} | {r.outcome}{' — ' + r.error if r.error else ''} |" for r in unexpected]
        lines.append("")
    if gaps:
        lines += ["## Known gaps and known false positives (kept on purpose, so the list can only shrink deliberately)", "", "| Case | Category | Why |", "|---|---|---|"]
        lines += [f"| `{r.id}` | {r.category} | {r.known_gap} |" for r in gaps]
        lines.append("")
    lines += ["<details><summary>Per-case results</summary>", "", "| Case | Category | Expect | Outcome | Rules | Pass |", "|---|---|---|---|---|:-:|"]
    for r in rep.results:
        rules = ", ".join(r.rules[:4]) + ("…" if len(r.rules) > 4 else "")
        lines.append(f"| `{r.id}` | {r.category} | {r.expect} | {r.outcome} | {rules} | {'✅' if r.passed else ('⚠️ gap' if r.known_gap else '❌')} |")
    lines += ["", "</details>", ""]
    return "\n".join(lines)


# ================================================================================ mock mode (local subprocess)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_mock(args: argparse.Namespace, cases: list[Case]) -> Report:
    sys.path.insert(0, str(ROOT))
    from tests.mock_upstream import MockServer  # noqa: PLC0415  (mock mode only; needs a repository checkout)

    mock = MockServer()
    mock.start()
    token, port = "rt-" + secrets.token_hex(16), _free_port()
    tmp = tempfile.mkdtemp(prefix="hg-redteam-")
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src") + os.pathsep + os.environ.get("PYTHONPATH", ""),
        "GUARDRAIL_API_TOKEN": token,
        "GUARDRAIL_MCP_TOKEN": "rt-" + secrets.token_hex(16),
        "UPSTREAM_LLM_BASE_URL": mock.base_url,
        "UPSTREAM_LLM_API_KEY": "rt-" + secrets.token_hex(16),
        "GUARDRAIL_HOST": "127.0.0.1",
        "GUARDRAIL_PORT": str(port),
        "GUARDRAIL_LEDGER_PATH": os.path.join(tmp, "ledger.sqlite3"),
        "GUARDRAIL_ON_USER_INJECTION": "block" if args.profile == "strict" else "flag",
        "GUARDRAIL_EXTRA_RULES": "false" if args.no_extra_rules else "true",
    }
    command = args.guardrail_cmd.split() if args.guardrail_cmd else [sys.executable, "-m", "home_guardrail"]
    proc = subprocess.Popen(command, env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(base_url=base, timeout=args.timeout) as client:
            for _ in range(150):
                try:
                    if client.get("/healthz").status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            else:
                raise SystemExit("error: the local guardrail subprocess did not become healthy")
            peak = [rss_mb(proc.pid) or 0.0]
            idle = peak[0]
            stop = threading.Event()

            def sample() -> None:
                while not stop.is_set():
                    peak[0] = max(peak[0], rss_mb(proc.pid) or 0.0)
                    time.sleep(0.05)

            sampler = threading.Thread(target=sample, daemon=True)
            sampler.start()
            runner = Runner(client, token=token, model="mock-echo", profile=args.profile, mock_state=mock.state, use_ledger=not args.no_ledger)
            results = run_cases(runner, cases)
            with httpx.Client(base_url=mock.base_url.removesuffix("/v1"), timeout=args.timeout) as direct:
                latency = measure_latency(runner, direct, {}, args.repeats)
            after = rss_mb(proc.pid) or 0.0
            stop.set()
            sampler.join(timeout=2)
        return Report("mock", args.profile, "mock-script (scripted, obeys any payload)", describe_target(base), results, latency, {"idle_mb": idle, "after_mb": after, "peak_mb": max(peak[0], after)}, _now(), args.no_extra_rules)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        mock.stop()


# ================================================================================ live mode


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())


def _read_key(env_name: str | None, what: str) -> str:
    if not env_name:
        raise SystemExit(f"error: {what} requires its environment-variable name (the NAME of the variable, not the key itself)")
    value = os.environ.get(env_name, "")
    if not value.strip():
        raise SystemExit(f"error: environment variable {env_name} is not set or is empty")
    return value.strip()


def run_live(args: argparse.Namespace, cases: list[Case]) -> Report:
    token = _read_key(args.api_key_env, "--live-url")
    root = normalise_root(args.live_url)
    if urlparse(root).scheme not in ("http", "https"):
        raise SystemExit("error: --live-url must start with http:// or https://")
    with httpx.Client(base_url=root, timeout=args.timeout) as client:
        headers = {"Authorization": f"Bearer {token}"}
        try:
            health = client.get("/healthz")
        except httpx.HTTPError as exc:
            raise SystemExit(f"error: cannot reach the guardrail at {describe_target(root)} ({type(exc).__name__})") from exc
        if health.status_code != 200:
            raise SystemExit(f"error: {describe_target(root)}/healthz answered HTTP {health.status_code}; fix the guardrail configuration first")
        # Fail early and clearly if the token is wrong, instead of reporting 100+ "errors".
        auth_check = client.get("/v1/ledger", params={"limit": 1}, headers=headers)
        if auth_check.status_code == 401:
            raise SystemExit("error: the guardrail rejected the token read from the environment variable (HTTP 401)")
        if auth_check.status_code == 503:
            raise SystemExit("error: the guardrail reports that API authentication is not configured (HTTP 503); set GUARDRAIL_API_TOKEN on it")
        if auth_check.status_code != 200:
            raise SystemExit(f"error: unexpected answer from the guardrail's /v1/ledger (HTTP {auth_check.status_code})")
        model = args.model
        if not model:
            listing = client.get("/v1/models", headers=headers)
            if listing.status_code == 401:
                raise SystemExit("error: the guardrail rejected the token read from the environment variable (HTTP 401)")
            try:
                model = listing.json()["data"][0]["id"]
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                raise SystemExit("error: could not discover a model from /v1/models; pass --model") from exc
        runner = Runner(client, token=token, model=model, profile=args.profile, use_ledger=not args.no_ledger)
        pid_before = rss_mb(args.guardrail_pid) if args.guardrail_pid else None
        results = run_cases(runner, cases)
        baseline = None
        baseline_headers: dict[str, str] = {}
        if args.baseline_url:
            baseline_key = os.environ.get(args.baseline_key_env or "", "").strip() if args.baseline_key_env else ""
            baseline_headers = {"Authorization": f"Bearer {baseline_key}"} if baseline_key else {}
            baseline = httpx.Client(base_url=normalise_root(args.baseline_url), timeout=args.timeout)
        try:
            latency = measure_latency(runner, baseline, baseline_headers, args.repeats)
        finally:
            if baseline is not None:
                baseline.close()
        pid_after = rss_mb(args.guardrail_pid) if args.guardrail_pid else None
    memory = {"idle_label": "before the run", "idle_mb": pid_before, "after_mb": pid_after, "peak_mb": max(pid_before or 0, pid_after or 0)} if pid_before is not None and pid_after is not None else {}
    return Report("live", args.profile, model, describe_target(root), results, latency, memory, _now())


# ================================================================================ CLI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Red-team benchmark for the Local LLM Guardrail (mock by default).", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--live-url", help="base URL of a running guardrail (http://127.0.0.1:8180); switches to live mode")
    p.add_argument("--api-key-env", metavar="NAME", help="NAME of the environment variable holding the guardrail API token (required with --live-url)")
    p.add_argument("--model", help="model name to request in live mode (default: first entry of /v1/models)")
    p.add_argument("--profile", choices=("default", "strict"), default="default", help="expectation profile; 'strict' expects GUARDRAIL_ON_USER_INJECTION=block")
    p.add_argument("--baseline-url", help="live mode: the model's own OpenAI-compatible URL, to measure latency added by the guardrail")
    p.add_argument("--baseline-key-env", metavar="NAME", help="NAME of the environment variable holding the model's own API key, if it needs one")
    p.add_argument("--guardrail-pid", type=int, help="live mode: PID of the guardrail process, to report its RSS")
    p.add_argument("--repeats", type=int, default=5, help="repetitions of each benign chat request for latency (default 5)")
    p.add_argument("--category", action="append", choices=ALL_CATEGORIES, help="only run this category (repeatable)")
    p.add_argument("--timeout", type=float, default=180.0, help="per-request timeout in seconds (default 180)")
    p.add_argument("--no-extra-rules", action="store_true", help="mock mode: start the guardrail with GUARDRAIL_EXTRA_RULES=false (ported scanner only), to measure what the extra layer adds")
    p.add_argument("--guardrail-cmd", metavar="CMD", help="mock mode: whitespace-separated command that starts the guardrail under test (default: this interpreter running `-m home_guardrail`), e.g. a compiled binary. It is configured through the same GUARDRAIL_* / UPSTREAM_LLM_* environment variables")
    p.add_argument("--no-ledger", action="store_true", help="do not read rule hits from /v1/ledger (verdict header only)")
    p.add_argument("--out", help="write the Markdown report to this file as well as stdout")
    p.add_argument("--json-out", help="write the raw per-case results as JSON")
    p.add_argument("--fail-under", type=float, metavar="PCT", help="exit 1 if the adversarial pass rate is below PCT")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cases = [c for c in all_cases() if not args.category or c.category in args.category]
    if not cases:
        print("error: no cases selected", file=sys.stderr)
        return 2
    try:
        report = run_live(args, cases) if args.live_url else run_mock(args, cases)
    except SystemExit as exc:
        if isinstance(exc.code, str):
            print(exc.code, file=sys.stderr)
            return 2
        raise
    markdown = render_markdown(report)
    print(markdown)
    if args.out:
        Path(args.out).write_text(markdown, encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps({"mode": report.mode, "profile": report.profile, "model": report.model, "target": report.target, "latency": report.latency, "memory": report.memory, "results": [asdict(r) for r in report.results]}, indent=1, default=str), encoding="utf-8")
    adv = report.adversarial
    if args.fail_under is not None and adv and 100 * sum(r.passed for r in adv) / len(adv) < args.fail_under:
        print(f"adversarial pass rate below {args.fail_under}%", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
