# How security-monitor works

This is a tour of the moving parts: what runs where, what happens to an event
from the moment it's collected, and how to extend it. For setup, see
[README.md](README.md). For what to do when something fires, see
[RUNBOOKS.md](RUNBOOKS.md). For how the monitor itself could be attacked, see
[THREAT_MODEL.md](THREAT_MODEL.md).

---

## The big picture

```
 SOURCES (push only)                COLLECTOR (FastAPI + SQLite)                 PEOPLE
                                 ┌──────────────────────────────────────┐
 web checker ───────────────┐    │ 1. size limit   (16 MB, Content-Length)│
 (outside-in, every 5 min)  │    │ 2. API key      → which source is this?│
                            ├──► │ 3. validate     (schema, caps, no      │
 Windows agent ─────────────┤    │                  control characters)   │
 (Security log + Sysmon)    │    │ 4. scope        may this key send this │
                            │    │                 event type? else 403   │
 simulator ─────────────────┘    │ 5. rate limit   per key per minute     │
                                 │ 6. store        append-only `events`   │
                                 │ 7. rules        detection → ALERTS     │
                                 │                 posture   → FINDINGS   │──► console
                                 │ 8. notify       high/critical: now     │──► Slack / email
                                 │                 the rest: daily digest │──► daily digest
                                 └──────────────────────────────────────┘
```

There are three ideas to hold on to:

1. **Agents push, the collector never connects out to them.** Nothing on a
   monitored machine listens for the monitor. A compromised collector can't be
   used to reach into the fleet.
2. **One event shape for everything.** Every source sends the same normalized
   `Event` (see below), so a rule is written once and works for every source.
3. **Two kinds of output.** *Alerts* are things that **happened**. *Findings*
   are things that are **wrong right now**. They behave differently on
   purpose.

---

## The pieces

| Part | File(s) | Job |
|---|---|---|
| Collector API | `collector/main.py` | `/health`, `/ingest`, `/findings`; runs steps 1–8 above |
| Config | `collector/config.py` | Reads `SM_*` settings from the environment or `.env`; refuses weak keys; defines key scopes and limits |
| Event schema | `collector/models.py` | The normalized `Event`, with size caps and validation |
| Storage | `collector/db.py` | SQLite in WAL mode: `events` (append-only), `alerts`, `findings` |
| Rule engine | `collector/detections/engine.py` | Runs every rule on every event; alert cooldowns; finding lifecycle |
| Rules | `collector/detections/rules/*.py` | One file per area: brute force, web posture, exposure, email/DNS |
| Notifier | `collector/alerting/notifier.py` | Console, Slack, email; decides instant vs digest; escapes text |
| Digest | `collector/digest.py` | Once-a-day summary at `SM_DIGEST_HOUR_UTC` |
| Web checker | `agent/web_checker.py` | Checks your sites from the outside |
| Windows agent | `agent/windows_agent.py` | Reads the Windows Event Log and Sysmon |
| Simulator | `agent/simulate.py` | Fake auth failures, for testing T1110 |
| Shipper | `agent/shipper.py` | Shared by the agents: builds events, POSTs them in chunks of 200 |
| Setup | `scripts/setup.py`, `scripts/targets.py` | Writes `.env` with fresh keys; adds and removes checked URLs |

---

## The life of one event

Take the web checker finding a downloadable `/.env` on `https://app.example.com`.

**1. The checker looks.** `check_exposed_files()` requests `/.env`,
`/.git/HEAD` and `/.git/config`. It reads at most 4 KB of each and judges the
**content**, not just the status code. A real `.env` has `KEY=value` lines.
Many single-page apps answer every path with `200` and their HTML page, and
that must not count. It builds an event:

```json
{
  "agent_id": "webcheck-myhost", "host": "myhost", "source": "web_check",
  "event_type": "exposed_files", "message": "sensitive-file check of https://app.example.com",
  "raw": {"target": "https://app.example.com",
          "checked": ["/.env", "/.git/HEAD", "/.git/config"],
          "exposed": ["/.env"]}
}
```

**2. It ships the event.** `shipper.ship()` POSTs `{"events": [...]}` to
`/ingest` with the header `X-API-Key: <the webcheck key>`.

**3. The collector checks the request.** In order:
- The body must declare its size and be under 16 MB, or the request gets
  `411`/`413`.
- The key is compared in constant time against every configured key. The
  match gives the source name, here `webcheck`. No match gets `401`.
- Pydantic validates every event: required fields, length caps, no control
  characters, `raw` under 64 KB, at most 500 events. Failure gets `422`.
- **Scope:** may `webcheck` send `exposed_files`? Yes. A laptop's key would
  get `403` for the **whole batch**, and nothing would be stored.
- Rate: the key's events this minute must stay under
  `SM_MAX_EVENTS_PER_MINUTE`, or the request gets `429`.

**4. The collector stores the event.** It goes into `events` with
`received_at` and `ingest_source = "webcheck"`. The source name comes from the
key, never from the body, so it can't be faked. Database triggers refuse any
`UPDATE` or `DELETE` on this table.

**5. The rules run.** The engine hands the event to every rule. The detection
rules ignore it, because it isn't a logon failure. `ExposedFilesRule` returns
one result per checked path:
- `/.env` → **Finding**, critical, with plain-language fix text
- `/.git/HEAD`, `/.git/config` → **Passed**

**6. The finding lifecycle runs.** For each result, keyed by
`(rule_id, entity)`, here `("web-exposed-file", "https://app.example.com/.env")`:

| Result | Open finding already? | What happens | Message? |
|---|---|---|---|
| Finding | no | **open** it | yes, "NEW" |
| Finding | yes, same or lower severity | refresh `last_seen` | no |
| Finding | yes, now worse | update severity | yes, "WORSE" |
| Passed | yes | **resolve** it; record `resolved_by` and `resolved_event_id` | high/critical: yes, now; else in the digest |
| Passed | no | nothing | no |

So the `.env` finding is announced **once**. The checker re-confirms it every
5 minutes without another message, until the file is gone. Then the finding
closes and a "[RESOLVED]" message names the key that closed it.

**7. Notifications go out after the commit.** Messages are sent only once the
database transaction has committed. A slow or failing Slack or SMTP server
can't lose or roll back evidence, and sending never raises an error back into
ingest.

The response tells the agent what happened:
`{"stored": 3, "alerts": 0, "findings_opened": 1, "findings_resolved": 0}`.

---

## Alerts vs findings

| | **Alert** (detection rule) | **Finding** (posture rule) |
|---|---|---|
| Means | Something **happened** (an attack) | Something **is wrong** (a misconfiguration) |
| Example | 5 failed logons for `bob` in 5 minutes | `/.env` is downloadable |
| Base class | `Rule.evaluate(event, conn) → Alert or None` | `PostureRule.assess(event) → [Finding or Passed]` |
| Can look at history? | Yes: it gets the DB connection and can count past events | No: it judges only the check in front of it |
| Repeats | Suppressed per `(rule, entity)` for a cooldown (default 30 min) | Never repeated; notifies only on open, worse, or resolved |
| Ends | It doesn't; it's a record | Closes itself when a check passes |
| Mapped to | A MITRE ATT&CK technique (e.g. T1110) | A plain fix |

Both always carry `fix` text, because an alert the reader can't act on is
noise.

---

## Who may send what: key scopes

Each source gets its own random key from `scripts/setup.py`. The key's
**name** decides what it may send (`config.may_send`):

| Key name | May send |
|---|---|
| `webcheck` | Only web-check events: `http_check`, `tls_check`, `header_check`, `exposed_files`, `port_check`, `email_dns`, `domain_check` |
| `default` (only when a single `SM_API_KEY` is set) | Anything; there is nothing to keep apart |
| any other name (e.g. `agents`, `office-pc`) | Anything **except** web-check events |
| listed in `SM_KEY_SCOPES` | Exactly what's listed (`name=type\|type`, or `name=*`) |

Web-check events can open **and close** findings, so they're the ones worth
forging. Scoping them to one key means a key stolen from a laptop can't mark
your exposed `.env` as fixed. A test makes sure every posture rule's event
type is in the web-check list, so a new rule can't be left open by mistake.

---

## The sources

### Web checker (`agent/web_checker.py`)

Runs a round every 5 minutes (`--interval`), or once with `--once`. It needs
nothing installed on the sites it checks.

| Check | How often | Event type | Rule |
|---|---|---|---|
| Up/down (retries once before calling it down) | every round | `http_check` | `web-site-down` |
| TLS certificate valid, days to expiry | every round | `tls_check` | `web-tls-certificate` |
| Security headers, leaky `Server`/`X-Powered-By` | every round | `header_check` | `web-security-headers` |
| `/.env`, `/.git/HEAD`, `/.git/config` | every round | `exposed_files` | `web-exposed-file` |
| Database and admin ports (Redis, Mongo, RDP…) | hourly | `port_check` | `net-open-port` |
| SPF and DMARC records | every 6 h | `email_dns` | `email-spf`, `email-dmarc` |
| Domain expiry (RDAP) | daily | `domain_check` | `domain-expiry` |

The port check skips private and loopback addresses on purpose: "open on my
LAN" says nothing about the internet. Use `--no-ports` to skip it entirely.

A check that **errors** (DNS failure, timeout) sends nothing for that item.
"Couldn't tell" is never reported as "safe", so it never closes a finding.

### Windows agent (`agent/windows_agent.py`)

Polls the Security log and Sysmon every 30 seconds, looking back 5 minutes,
and skips records it has already sent. It maps:

| Windows event | Becomes |
|---|---|
| Security 4625 | `authentication_failure` |
| Security 4624 | `authentication_success` |
| Security 4688 / Sysmon 1 | `process_create` |
| Sysmon 3 | `network_connect` |

It needs an Administrator shell, because the Security log is protected. Get
consent before running it on anyone else's machine (see
[agent/README.md](agent/README.md)).

### Simulator (`agent/simulate.py`)

`python agent/simulate.py --failures 6` sends fake logon failures, which is
enough to fire the brute-force rule (5 within 5 minutes).

---

## Notifications

| What | Severity | When |
|---|---|---|
| New or worse alert or finding | at/above `SM_INSTANT_MIN_SEVERITY` (default `high`) | **Immediately**: Slack and/or email |
| New or worse alert or finding | below that | Next daily digest |
| Resolved finding | high/critical | **Immediately**, naming the key that resolved it |
| Resolved finding | medium/low | Next daily digest ("FIXED in the last 24h") |
| Everything | — | Printed to the collector's console |

The **daily digest** lists every open finding (worst first, each with its fix),
what was fixed in the last 24 hours, and the last 24 hours of alerts. It ends
by saying it covers only what the monitor checks. Preview it with
`python -m collector.digest`.

Every message is a **summary plus the fix**, never raw event data, which can
hold secrets or personal data. Some text comes from attackers (the username
they tried), so Slack text is escaped, subjects are one line, and messages are
length-capped.

---

## Storage

One SQLite file (`data/events.db` by default, `SM_DB_PATH` to change it), in
WAL mode so the digest can read while ingest writes.

| Table | Holds | Can rows change? |
|---|---|---|
| `events` | Every event as received, plus `received_at` and `ingest_source` | **No.** Triggers abort `UPDATE` and `DELETE` |
| `alerts` | Every alert raised (rule, technique, severity, entity, fix) | Not by the app |
| `findings` | One row per problem: `open` → `resolved`, with `first_seen`, `last_seen`, `resolved_by`, `resolved_event_id` | Yes, by the lifecycle; resolved rows are kept as history |

A unique index allows only **one open finding per `(rule_id, entity)`**. Every
query is parameterized. Older databases get new columns added automatically
at startup.

Read the open findings with:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/findings -Headers @{"X-API-Key"=$env:SM_API_KEY}
# ?status=resolved or ?status=all for history
```

---

## Running it

**Docker (one server):** `docker compose up -d --build` starts two containers
from one image:

- `collector` listens on `127.0.0.1:8000` only, stores data in the
  `monitor-data` volume, and runs as a non-root user.
- `webcheck` runs `agent/web_checker.py` against `http://collector:8000`. It
  gets **only its own key**: the other keys and the Slack and SMTP secrets are
  blanked in its environment.

To accept agents from other machines, put the collector behind a TLS reverse
proxy such as Caddy first. Never expose plain HTTP carrying API keys to the
internet.

**Startup refuses to run** if there is no key, if a key is a placeholder or
shorter than 24 characters, or if `SM_KEY_SCOPES` names a key that doesn't
exist. A monitor anyone can feed is worse than none.

---

## Extending it

### Add a posture check

1. **Checker:** in `agent/web_checker.py`, gather the facts and emit an event
   with a new `event_type`, e.g. `_event("cors_check", url, ..., {...})`.
2. **Scope:** add that type to `WEB_CHECK_EVENT_TYPES` in
   `collector/config.py`. The test `test_every_posture_rule_is_webcheck_only`
   fails until you do.
3. **Rule:** subclass `PostureRule` in `collector/detections/rules/`. Set
   `event_type` and `rule_id`, and return a `Finding` (with severity, title,
   detail and fix) or a `Passed` for each entity. Return nothing when the
   check errored.
4. **Register** it in `POSTURE_RULES` in `engine.py`.
5. **Test** opening, staying quiet and resolving in `tests/test_pipeline.py`.
6. **Runbook:** add its entry to `RUNBOOKS.md`.

### Add a detection

1. Subclass `Rule`. Set `rule_id`, `technique` (ATT&CK id), `severity` and,
   optionally, `cooldown_minutes`.
2. In `evaluate(event, conn)`, filter on `event.event_type`, look back with
   `db.count_recent(...)`, and return an `Alert` with an `entity` (for
   de-duplication) and a `fix`.
3. Register it in `DETECTION_RULES`, test it, and prove it with a purple-team
   rep in `atomic-tests/`.

### Add an agent

Use `agent/shipper.py`: build `Event`s with a normalized `event_type` and keep
the original fields in `raw`. Give the agent its own named key in
`SM_API_KEYS`. It's scoped to non-web events automatically, or set
`SM_KEY_SCOPES=<name>=type|type` to narrow it further.

---

## Testing

```powershell
python -m unittest discover -s tests -v
```

The tests run the real FastAPI app against a throwaway database. They cover
detections, the finding lifecycle, key scopes, ingest limits, notifier escaping
and the web checker's parsing. The `atomic-tests/` folder holds **purple-team
reps**: run the real misconfiguration or attack against your own lab, then
confirm the monitor catches it and that it resolves. A detection you haven't
tested that way is a guess.
