# NonceGate Telegram watcher (`noncegate watch-telegram`)

An optional helper that sends a short, de-identified Telegram message whenever NonceGate records an **anomalous**
event. It is a port of `scripts/telegram_watcher.py` and behaves the same way.

**The proxy never talks to Telegram.** `noncegate` (proxy mode) contains no call into this code and opens no
connection except to the upstream model you configured. Only the separate subcommand `noncegate watch-telegram`
connects to Telegram, and only when you run it. If you never run it, nothing changes. A test in `rust/tests/watcher_it.rs`
checks that no other source file mentions the Telegram API.

The watcher reads the ledger **only through the proxy's read-only HTTP API** (`GET /v1/ledger`, `GET /v1/ledger/{id}?bodies=false`)
with the API token. It never opens the SQLite file and never reads request or response bodies.

## Quick start

```sh
cp rust/.env.telegram-watcher.example .env.telegram-watcher   # fill in the three required values; the real file is git-ignored
noncegate watch-telegram --dry-run --once    # print what would be sent; needs no Telegram settings and never writes state
noncegate watch-telegram --once              # one poll, then exit (cron)
noncegate watch-telegram                     # keep polling every WATCHER_POLL_INTERVAL_S seconds (default 15)
```

The first run (no state file yet) records the newest event as the starting point and sends nothing; alerts start with
the next event. Pass `--from-start` to alert on anomalies that are already in the ledger.

## What triggers an alert

| type                | when                                                         |
|---------------------|--------------------------------------------------------------|
| `blocked`           | the request was refused by the injection fence               |
| `tool_blocked`      | a dangerous tool call was removed from the model's reply     |
| `approval_required` | a tool call is waiting for human approval                    |
| `secret_redaction`  | a secret or personal identifier was masked in the reply      |

Normal `allowed` traffic, and merely *flagged* or *modified* events, are never sent.

## What a message may contain

The text is **assembled from a whitelist**, never produced by serialising an event:

```
NonceGate alert - event #41
type: tool_blocked, secret_redaction
time: 2026-12-27T01:02:03.456+00:00
rules: fs.rm_critical, ignore_previous
redacted: openai_key x2, password x1
tool calls: deny x1, approval_required x1
approvals: #3
note: a dangerous tool call was removed from the model's reply; secrets or personal identifiers were masked in the reply
```

Only these fields are ever read: event id, anomaly type(s), timestamp, rule names (rule-hit kinds and tool-gate rule
ids, never their excerpts), redaction kinds and counts, tool-gate decision counts (`deny`, `approval_required`),
approval numbers, and one fixed sentence per type. Every identifier is checked against `[A-Za-z0-9_.:-]{1,64}` first,
the timestamp against an ISO-8601 shape (otherwise it is sent as `unknown`), and the whole message is capped at 3500
characters.

**Never** read into a message: prompts, model replies, tool names, tool arguments, model names, client labels, request
ids, hashes, rule excerpts, secret values (not even their `[REDACTED:...]` form). The message is plain text: no
`parse_mode`, no markup, no buttons. The bot token travels in the request URL only, never in the body, and is never
printed or logged (log lines are also scrubbed of both tokens as a second layer).

If one poll finds more anomalies than `--max-alerts`, the rest become **one** summary message with counts per type and an
event-id range, nothing else.

## Settings

Environment variables, or a `KEY=VALUE` file (`./.env.telegram-watcher` is read when present; `--env-file PATH` picks
another). Real environment variables are never overridden by the file.

| variable                      | default                              | meaning |
|-------------------------------|--------------------------------------|---------|
| `TELEGRAM_BOT_TOKEN`          | required (not for `--dry-run`)       | from @BotFather, `<digits>:<letters>` |
| `TELEGRAM_CHAT_ID`            | required (not for `--dry-run`)       | numeric chat id (negative for groups) or `@channelname` |
| `NONCEGATE_API_TOKEN`         | required                             | the same value as `GUARDRAIL_API_TOKEN` |
| `NONCEGATE_BASE_URL`          | `http://127.0.0.1:8180`              | where NonceGate listens; a non-loopback host needs `--allow-remote` |
| `WATCHER_STATE_FILE`          | `data/telegram-watcher.state.json`   | the cursor (newest event id handled) |
| `WATCHER_POLL_INTERVAL_S`     | `15`                                 | seconds between polls, 1 to 3600 |
| `WATCHER_MAX_ALERTS_PER_POLL` | `10`                                 | individual messages per poll, 1 to 100 |

Command line (the same names as the Python script; `--opt=value` and unambiguous prefixes such as `--max` work too):

```
--once            poll one time and exit
--dry-run         print the messages instead of sending them; never writes the state file
--from-start      on the first run, alert on anomalies already in the ledger
--env-file PATH   KEY=VALUE file to read
--base-url URL    NonceGate address (overrides NONCEGATE_BASE_URL)
--allow-remote    allow a non-loopback NonceGate address (the API token will be sent there)
--state-file PATH cursor file
--interval SEC    seconds between polls
--max-alerts N    individual messages per poll before the rest are summarised
-v, --verbose     log at debug level
-h, --help
```

Error messages name a variable, never its value. A configuration error exits with code 2 before anything is contacted.

## Behaviour you can rely on

* **Cursor.** The newest handled event id is stored in the state file, written atomically (temp file + rename) with
  mode `0600`. Delivery is *at least once*: if the process dies between sending and saving, one message can repeat.
  A corrupt state file stops the watcher (exit 2) rather than replaying history; delete it to start over. If the ledger
  is replaced by a newer, shorter one, the cursor is reset without a flood.
* **Failures never lose an alert.** A temporary Telegram failure (HTTP 429, 5xx, a network error) leaves the cursor where
  it was, so the same alert is retried on the next poll. In continuous mode the wait grows (`interval x 2^failures`, or
  Telegram's `retry_after` if that is longer; never more than 300 s). Telegram rejecting one message (HTTP 400) skips that event only.
* **Fatal errors stop the loop** (exit 1, no retry storm): a wrong bot token or chat id (HTTP 401, 403, 404) and a
  NonceGate API token that is refused or not configured (HTTP 401, 403, 503).
* **Pacing.** Consecutive sends are 1.1 s apart (Telegram's per-chat limit).
* **No redirects.** Neither the ledger nor Telegram requests follow a redirect, so a bearer token or bot token can never
  be forwarded to another address.
* **Shutdown.** SIGINT and SIGTERM end the loop after the current poll (exit 0); a second signal exits at once.
* **Exit codes:** `0` ok, `1` a poll failed (`--once`) or a fatal error stopped the loop, `2` configuration error.

## Run it unattended

All paths below are examples; use your own.

cron (one poll every five minutes; the first run only sets the starting point):

```
*/5 * * * * cd /opt/noncegate && ./noncegate watch-telegram --once >> /var/log/noncegate-watcher.log 2>&1
```

systemd (`/etc/systemd/system/noncegate-watcher.service`). Exit codes 1 and 2 mean "fix the configuration", so they are
not restarted:

```
[Unit]
Description=NonceGate Telegram watcher
After=network-online.target

[Service]
WorkingDirectory=/opt/noncegate
ExecStart=/opt/noncegate/noncegate watch-telegram --env-file /opt/noncegate/.env.telegram-watcher
Restart=on-failure
RestartPreventExitStatus=1 2
User=noncegate

[Install]
WantedBy=multi-user.target
```

launchd (`~/Library/LaunchAgents/org.example.noncegate-watcher.plist`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>org.example.noncegate-watcher</string>
  <key>WorkingDirectory</key><string>/opt/noncegate</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/noncegate/noncegate</string>
    <string>watch-telegram</string>
    <string>--env-file</string>
    <string>/opt/noncegate/.env.telegram-watcher</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>30</integer>
</dict>
</plist>
```

Keep the env file readable by the service user only (`chmod 600`); it holds the bot token.

## Testing hook

`NONCEGATE_TELEGRAM_API_BASE` replaces `https://api.telegram.org` so the tests can use a local mock. It is accepted **only**
for an `http://` loopback address (`127.0.0.1`, `localhost`, `::1`); anything else is a configuration error, so it cannot
be used to redirect the bot token to another host. Do not set it in production.

## Differences from `scripts/telegram_watcher.py`

* Log lines carry a UTC ISO-8601 timestamp (`2026-12-27T01:02:03.456Z`) instead of local time.
* Timestamps and tokens are validated with ASCII digits only (the Python regexes also accept other Unicode digits).
* A `NONCEGATE_BASE_URL` that contains `user:pass@` is refused (it could hide the real host from the loopback check).
* Requests to NonceGate ignore `HTTP_PROXY` and friends (the API token must not go to a proxy). Telegram requests honour
  them, as in Python.
* An unreadable env file or a state file that cannot be written is reported with a message and exit code 2 or 1
  respectively, where the Python script would stop with a traceback.
* Transport errors are reported by class only (`ConnectionRefusedError`, `Timeout`, ...), never by message.

## Tests

`cargo test --test watcher_it` runs the watcher against two throw-away HTTP servers on `127.0.0.1` (a mock ledger API
and a mock Telegram endpoint). Telegram is never contacted.
