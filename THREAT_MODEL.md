# Threat model — the collector

**Last reviewed:** 2026-11-27 (Phase 1, collector v0.3.0)

**Status:** the top risk and fixes 2, 3 and 5 below are done in v0.3.0.
The STRIDE tables describe the risks as found in v0.2.0; the "Done" notes say
what changed.
**Method:** STRIDE over the collector and the paths into and out of it.
**Re-review when:** a new endpoint, a new event source, a UI or login, TLS, or
anything that changes who can reach the collector. Phase 4 has a full re-review.

The monitor is the most valuable target in the company it protects. It knows
what is broken, it holds the alerting secrets, and people trust what it says.
An attacker who can make it stay quiet, or say the wrong thing, has bought
themselves time. This document asks: **how could someone make the monitor lie,
leak, or go silent?**

---

## What we're protecting

| Asset | Why an attacker wants it |
|---|---|
| **The truth of the findings list** | Closing a critical finding hides an open door; a fake "all clear" is worse than no monitor |
| **The alert channel** (Slack/email) | People trust it, so a message there is a perfect phishing lure; flooding it gets it muted |
| **Open findings** (`GET /findings`) | A ready-made list of every weak spot, worst first |
| **Secrets in `.env`** | API keys, Slack webhook URL, SMTP password |
| **The event log** | Evidence after an incident; it may also hold usernames and IPs (personal data) |
| **Availability** | A monitor that is down or full is silent, and silence looks like "fine" |

## How data flows (trust boundaries marked `║`)

```
  monitored sites        web checker container          collector container        outside
  (internet)         ║   (webcheck key only)        ║   (all keys, all secrets) ║
  ───────────────►   ║   checks, builds events  ──POST /ingest──►  rules ─► SQLite
                     ║                              ║        │                   ║
  Windows PCs        ║   Windows agent (agents key) ║        └─ notify ──────────╫─► Slack / SMTP
  (attacker can      ║   reads Security log,    ──POST /ingest──►                ║
   type usernames)   ║   ships events               ║   GET /findings ◄── any key║
```

Boundaries that matter:

1. **Agent → collector.** The only authentication is the `X-API-Key` header,
   over plain HTTP. Compose binds port 8000 to `127.0.0.1` and says to put TLS
   in front before exposing it. Nothing enforces that yet (Caddy is Phase 4).
2. **Monitored system → agent.** Some fields are chosen by the attacker. The
   username in a failed Windows logon is whatever they typed. A site's headers
   and the body of `/.env` come from the site being checked.
3. **Collector → Slack/email.** Text built from event fields leaves the system
   and is read by people.

What's already done well, so we don't undo it:

- Collector won't start with missing, placeholder or short keys.
- Constant-time key comparison that checks every key.
- One key per source, so a key can be revoked alone.
- Parameterized SQL everywhere.
- Events table is append-only, enforced by triggers.
- Container runs as a non-root user.
- The web checker container gets only its own key: no other keys, no Slack or
  SMTP secrets.
- Agents are outbound-only. The collector has no "command the agent" endpoint.
- Notifications send a summary and the fix, never raw events.
- A Slack or email failure can't roll back stored events.

---

## STRIDE

Severity here is **likelihood × impact for a typical pilot**: one VPS, one or
two agent keys, one Slack channel.

### S — Spoofing (pretending to be someone else)

| ID | Threat | Today | Risk |
|---|---|---|---|
| TM-01 | **Any valid key can send any event type for any agent or host.** `require_api_key` returns the source name, but `/ingest` discards it. `agent_id`, `host`, `source` and `event_type` are all taken from the request body. A key stolen from a laptop running the Windows agent can send `exposed_files` or `http_check` events as if it were the web checker. | Not mitigated | **High** |
| TM-02 | Someone without a key guesses one. | 32-byte random keys from `setup.py`, minimum length 24, constant-time compare | Low |
| TM-03 | Someone reads a key off the network. | Safe on localhost and inside the Compose network. If a user exposes port 8000 to reach remote agents, the key travels in clear text. | Medium (until TLS) |

### T — Tampering (changing data or what the monitor believes)

| ID | Threat | Today | Risk |
|---|---|---|---|
| TM-04 | **Forged "it's fixed" events close real findings.** Posture rules trust `raw.checked` / `raw.exposed` from the event. Sending `{"checked": ["/.env"], "exposed": []}` for the target resolves the critical `.env` finding. Resolved notices go only to the next digest, so nobody gets an interruption. Same trick works for open ports, site down, TLS, and so on. | Not mitigated (follows from TM-01) | **High** |
| TM-05 | Forged events open fake findings or fire fake brute-force alerts. Mostly noise, but see TM-07. | Not mitigated | Medium |
| TM-06 | Backdated `timestamp` slips auth failures outside the T1110 window, so a real brute force doesn't fire. | Rules use the agent's timestamp; `received_at` is stored but unused | Low–Medium |
| TM-07 | **Text injection into Slack/email.** Alert titles include `event.user`, and finding titles include `raw.target`. Slack renders `<https://evil.example|Reset your password>` as a link. Via the Windows agent this needs **no key**: an attacker trying RDP or SMB logons chooses the username, it lands in event 4625, and it appears in a trusted security channel. (Windows caps usernames at about 20 characters, which limits this, but a short link or `@channel` still fits.) | Not mitigated | Medium |
| TM-08 | Someone with shell access edits `findings` or `alerts`, or deletes the DB file. | Triggers protect `events` only. Findings and alerts are mutable by design. File permissions are the only barrier. Hash-chaining and off-box copies are Phase 4. | Medium (needs host access) |

### R — Repudiation (can't tell who did what)

| ID | Threat | Today | Risk |
|---|---|---|---|
| TM-09 | **We don't record which key sent an event.** After a TM-04 incident we couldn't tell which key to revoke. `agent_id` is self-reported, so it doesn't count. | Not mitigated | **High** (it's what makes TM-04 hard to investigate) |
| TM-10 | A finding is resolved with no link to the event that resolved it. | `resolved_at` only | Low |

### I — Information disclosure (leaks)

| ID | Threat | Today | Risk |
|---|---|---|---|
| TM-11 | **Every agent key can read `GET /findings`.** The least-protected machine's key returns the full list of weak spots. | Auth required, but no read/write split | Medium |
| TM-12 | `/docs`, `/redoc` and `/openapi.json` are on by default and unauthenticated. They map the API, but expose no data. | FastAPI defaults | Low |
| TM-13 | Event `raw` stores whatever the agent sent: usernames, IPs, process paths, possibly more. Nothing is ever deleted, because the table is append-only. | Agents send few fields; retention is Phase 4 | Medium (data-protection law) |
| TM-14 | `.env` holds every secret in plain text in the project folder. | Ignored by git and by `.dockerignore`; the web checker container has secrets blanked | Low–Medium (rely on file permissions) |

### D — Denial of service (make it fall over or go quiet)

| ID | Threat | Today | Risk |
|---|---|---|---|
| TM-15 | **Flooding with one key.** No limit on batch size, request body size, size of `raw`, or request rate. The events table is append-only, so junk can't be cleaned out without dropping the triggers, and the disk fills. | Not mitigated | Medium |
| TM-16 | **Alert flood mutes the channel.** The cooldown is per rule and per entity. A brute force across many usernames, or forged events, produces one instant Slack message per username, until people mute the channel. | Partly mitigated (cooldown) | Medium |
| TM-17 | Slow Slack or SMTP (10–15 s timeouts) runs inside the ingest request and ties up worker threads. | Notification happens after the commit, so no data is lost; it's only slow | Low |
| TM-18 | **A silent agent looks the same as a healthy one.** If the web checker is stopped or crashes, findings simply stop changing. No alert fires. | Not mitigated (missing-heartbeat alerts are in Phase 4) | Medium |

### E — Elevation of privilege (getting more access than you should)

| ID | Threat | Today | Risk |
|---|---|---|---|
| TM-19 | Every key can do everything: write any event type, read all findings. There are no scopes. | Not mitigated (the root of TM-01, TM-04 and TM-11) | **High** |
| TM-20 | A bug in the collector leads to code running on the host. | Non-root container, small dependency set, no shell-outs or deserialization of agent data beyond JSON/Pydantic | Low |
| TM-21 | `scripts/targets.py` restarts Docker, and whoever can run Docker is effectively root on that machine. | Docs: run it as the operator only | Low |

---

## Top risk: forged events can turn a red finding green (TM-01 → TM-04, with TM-09 and TM-19)

> **Done in v0.3.0** (steps 1–4). Keys are scoped in
> `config.may_send`; `/ingest` returns 403 for the whole batch if any event is
> out of scope; events store `ingest_source` and findings store `resolved_by`
> and `resolved_event_id`; critical/high resolutions go out instantly. Step 5,
> the purple rep, is still to do.

**Why this one:**

- **Impact:** it breaks the product's core promise, "a checklist that turns
  green when you've fixed it." An attacker who has found your exposed `.env`
  wants you not to notice. One request makes the finding disappear.
- **Effort:** low. Any one key is enough, including the least-protected one on
  a laptop. The request is a single `curl`.
- **Quiet:** resolved notices don't interrupt anyone. The next check by the
  real web checker reopens the finding within one round, but it arrives as
  "new", not as "someone closed this", and the attacker can keep closing it.
- **Hard to investigate:** we don't store which key sent the forgery (TM-09).

**Fix, small enough for one session (add to Phase 1):**

1. **Scope keys to event types.** Each key name maps to the event types it may
   send. Built-in defaults:
   - `webcheck`: `http_check`, `header_check`, `tls_check`, `exposed_files`,
     `port_check`, `email_dns`, `domain_expiry`
   - every other key: endpoint events (`authentication_failure`, Sysmon, …)

   Allow overrides with `SM_KEY_SCOPES=name=type|type`. `/ingest` rejects the
   **whole batch** with `403` if any event is outside the key's scope.
2. **Record the authenticated source.** Add an `ingest_source` column to
   `events`, filled from `require_api_key`, never from the request body. Store
   the resolving event's id on the finding.
3. **Make critical and high resolutions visible.** Send "resolved" for
   critical and high findings instantly, with the source that resolved it,
   instead of waiting for the digest. A surprise "fixed" message is a cheap
   tripwire.
4. **Tests:** an `agents` key sending `exposed_files` gets `403` and the
   finding stays open. A `webcheck` resolve stores `ingest_source = webcheck`.
5. **Purple rep:** with the lab from `atomic-tests/purple-01-exposed-env.md`
   open, try to close the `.env` finding with the `agents` key and confirm
   it's refused.

Scoping limits a stolen key to the events of the source it was stolen from. It
doesn't stop someone who has the web checker's own key. That residual risk is
covered by the instant "resolved" notice for now, and later by checks that
confirm a fix independently.

## Next in line (after the top risk)

| Order | Fix | Covers | Size |
|---|---|---|---|
| 2 ✅ | Escape `&`, `<`, `>` in everything sent to Slack (Slack's own escaping rules), cap field lengths. **Done:** escaping plus caps, control characters refused in event fields, email subjects forced onto one line | TM-07 | Small |
| 3 ✅ | Limits: max events per batch, max request body, max `raw` size, simple per-key rate limit. **Done:** 500 per batch, 16 MB per body (Content-Length required), 64 KB of `raw` per event, 10,000 events per key per minute (in memory) | TM-15 | Small |
| 4 | A separate **read** key for `GET /findings`; agent keys are write-only | TM-11 | Small |
| 5 ✅ | Turn off `/docs`/`/openapi.json` unless `SM_DEBUG=1` | TM-12 | Tiny |
| 6 | Cap instant alerts per rule per hour, then roll the rest into one summary message | TM-16 | Small |
| 7 | Missing-heartbeat alert and an outside ping on the collector | TM-18 | Phase 4 |
| 8 | Run time-window rules on `received_at`, or reject timestamps far from it | TM-06 | Small |
| 9 | TLS via Caddy in Compose; hash-chained events; off-box backup | TM-03, TM-08 | Phase 4 |

## Accepted for now

- **Someone with root on the collector host can do anything.** We say so
  plainly. Defences come in Phase 4: off-box copies and hash chain.
- **A stolen web checker key can still forge web results** after scoping. The
  instant "resolved" notice is the tripwire.
- **Self-hosted means the operator patches the OS and Docker.** The install
  docs must say so.
