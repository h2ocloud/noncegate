# NonceGate, Rust single binary

A feature-parity port of the Python NonceGate guardrail (`src/home_guardrail/`) to one small, self-contained executable.
Same HTTP API, same environment variables, same SQLite ledger format, same policy. The Python package is the reference
implementation: it stays in the repository, its tests keep running, and behaviour that differs is listed under
[Differences](#differences-from-the-python-build).

What you get from the Rust build:

* **One file, no runtime.** No Python, no virtualenv, no container needed. `rusqlite` bundles SQLite, the report page is
  embedded with `include_str!`, TLS (for an `https://` upstream) is `rustls`.
* **No GPU, no model.** The guardrail is rule-based; it uses 0 MB of VRAM.
* **Small and quiet.** See the measurements in the project report for binary size, idle and peak RSS, start-up time and
  added latency; they are produced by the commands in [Measuring](#measuring).
* **Offline.** Proxy mode opens exactly one kind of outbound connection: to the upstream you configured. The Telegram
  watcher is a separate subcommand that you have to start yourself.

## Build

```sh
cd rust
cargo build --release          # target/release/noncegate  (lto, codegen-units=1, opt-level "z", stripped)
cargo build --release --no-default-features   # same binary without the `watch-telegram` subcommand at all
cargo test                     # unit tests + HTTP integration tests + differential tests against recorded Python output
cargo clippy --all-targets -- -D warnings
```

Rust 1.80 or newer. The crypto provider used by `rustls` (`aws-lc-rs`) compiles a small amount of C, so a C compiler must
be installed; nothing else is needed.

## Run

```sh
cp .env.example ../.env        # or point the environment at the same names the Python build uses
openssl rand -hex 32           # one value for GUARDRAIL_API_TOKEN, another for GUARDRAIL_MCP_TOKEN
./target/release/noncegate     # = `noncegate serve`; reads ./.env, binds 127.0.0.1:8180
```

| Command | What it does |
|---|---|
| `noncegate` / `noncegate serve` | Run the proxy (needs `GUARDRAIL_API_TOKEN` and `UPSTREAM_LLM_BASE_URL`; without a usable token every request is refused). |
| `noncegate watch-telegram [--once] [--dry-run] ...` | The isolated Telegram anomaly watcher. See [`WATCHER.md`](WATCHER.md). |
| `noncegate verify-ledger [PATH]` | Verify a ledger's hash chain offline (Python or Rust written). Exit 0 = intact, 1 = tampered, 2 = cannot read. |
| `noncegate --version` / `--help` | |

Point any OpenAI-compatible client at `http://127.0.0.1:8180/v1` with the guardrail token as its API key.

### Endpoints (identical to the Python build)

```
GET  /health, /healthz            liveness/readiness, unauthenticated (`/health` is the alias; Python serves `/healthz`)
POST /v1/chat/completions         guarded proxy; `stream:true` is answered as buffered SSE after the whole reply was checked
GET  /v1/models                   proxied model list
GET  /v1/ledger  /v1/ledger/{id}  /v1/ledger/{id}/replay  /v1/ledger/verify
GET  /v1/approvals                POST /v1/approvals/{id}/decision
POST /v1/tools/preview            dry-run a tool call against the gate (never executes, never writes)
POST /mcp                         read-only MCP (JSON-RPC 2.0; its own token; 8 read-only tools; no approve tool)
GET  /ui  /ui/app.css  /ui/app.js embedded report page (GET only; carries no data; no external assets)
```

Everything except `/health(z)` and the static `/ui*` files needs `Authorization: Bearer <token>`. Configuration is the same
set of variables as the Python build; `.env.example` lists them.

## What it does to a request

1. **Fence.** Every part of the conversation that is not typed by the user or the operator (tool results, documents, anything the client marks `"untrusted": true`) is wrapped in a per-request random nonce fence. A forged closing marker inside the content is inert, and a forged fence is itself a detection.
2. **Detect.** Prompt-injection rules (plus the extra English/Chinese layer and decoded views of the text) run over the untrusted parts and the tool descriptions. Policy decides: `block`, `degrade` (offer no tools this turn), `flag`.
3. **Forward** to the one configured upstream, with only the upstream key.
4. **Check the reply.** Secrets and personal identifiers are masked (OpenAI/Anthropic/GitHub/AWS/Google/Slack/Stripe/Telegram/Hugging Face keys, JWT, bearer tokens, private-key blocks, URL credentials, password assignments, Taiwan national ID with checksum, Luhn-valid card numbers, zero-width characters), and every tool call goes through the gate: `deny`, `approval_required` (a human approves that exact call once, bound to its SHA-256, and it expires), or `allow`.
5. **Record, then reply.** The decision is appended to the hash-chained ledger *before* the reply is released; if the ledger cannot be written the reply is withheld (503).

## Ledger compatibility

`GUARDRAIL_LEDGER_PATH` points at the same SQLite file the Python build uses (schema `user_version=1`, WAL, hash chain
`entry_hash = sha256(prev_hash + canonical_json(decision_digest))`). Either implementation can verify, query and append to a
ledger the other wrote; `rust/tests/fixtures/python_ledger.sql` is a dump of a Python-written ledger that the Rust tests load
and verify, and `rust/scripts/cross_verify_ledger.py` drives both implementations against one ledger file and checks the chain in both directions.

## Measuring

Everything is local and uses the repository's scripted mock upstream; nothing leaves the machine.

```sh
# 1. adversarial + benign corpus (89 + 38 cases) against the compiled binary, both profiles
python scripts/redteam_benchmark.py --guardrail-cmd "$PWD/rust/target/release/noncegate" --profile default --json-out rust-default.json
python scripts/redteam_benchmark.py --guardrail-cmd "$PWD/rust/target/release/noncegate" --profile strict  --json-out rust-strict.json
python scripts/redteam_benchmark.py --profile default --json-out python-default.json      # Python baseline, same conditions
python rust/scripts/compare_benchmarks.py python-default.json rust-default.json           # per-case; exit 1 on any regression

# 2. the same corpus through --live-url against a separately started guardrail and mock
PYTHONPATH=src python rust/scripts/standalone_mock.py           # prints http://127.0.0.1:<port>/v1
UPSTREAM_LLM_BASE_URL=... GUARDRAIL_API_TOKEN=... rust/target/release/noncegate &
HG_TOKEN=... python scripts/redteam_benchmark.py --live-url http://127.0.0.1:8180 --api-key-env HG_TOKEN --model mock-echo

# 3. size, idle/peak RSS, cold start, latency
PYTHONPATH=src python rust/scripts/measure.py --binary rust/target/release/noncegate
```

## Differences from the Python build

The Python build is the specification; these are the places where the Rust build is deliberately or unavoidably different.
None changes a security decision.

* `/health` is served in addition to Python's `/healthz`.
* JSON numbers: integers beyond 64 bits and the non-standard `NaN`/`Infinity` literals are handled by `serde_json`, not by Python's `json`.
* The upstream client ignores `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (an outbound proxy cannot be set by an environment variable the guardrail did not intend to honour). Upstream failures are classified under the same `upstream_*` error codes; the free-text class names in messages differ.
* Authentication is checked before query/path parameter validation (Python validates parameters first for a few routes and so answers 422 to an unauthenticated caller; Rust answers 401 first).
* A SQL failure while reading the ledger on the response path is a 503 `ledger_unavailable` (Python would surface a 500).
* The Telegram watcher differs in small, listed ways: see `WATCHER.md`.

## Licence

AGPL-3.0, like the rest of the repository (see `../LICENSE`); the detection ideas and rule corpus derive from
[beenuar/AiSOC](https://github.com/beenuar/AiSOC) and keep its attribution (see `../NOTICE`). All Rust dependencies are
MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0 or CDLA-Permissive-2.0 licensed, which are compatible with AGPL-3.0;
`python rust/scripts/licenses.py` lists them.
