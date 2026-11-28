# Architecture — security-monitor

**Version:** collector v0.3.0 (Phase 1) · **Last reviewed:** 2026-11-28

This document covers the **shape** of the system: its parts, where they run,
how they talk, what is stored, and **why** it's built this way. For a
step-by-step walk through one event, see [HOW_IT_WORKS.md](HOW_IT_WORKS.md).
For how the monitor itself could be attacked, see
[THREAT_MODEL.md](THREAT_MODEL.md).

---

## Constraints that drive every decision

| Constraint | Means |
| --- | --- |
| **Cheap**: one $5–10/month VPS | ~512 MB RAM, one process, no external database or queue |
| **Simple**: run by a developer, not a security engineer | One `docker compose up`, one config file, one data file |
| **Actionable**: few messages, each with a fix | Findings that close themselves, cooldowns, a daily digest |
| **The monitor is a target** | Secure defaults, scoped keys, push-only agents, append-only log |

---

## System context

```text
                        ┌─────────────── one small server ───────────────┐
  your websites  ◄──────┤ web checker ──POST /ingest──►  COLLECTOR       │
  (outside-in checks)   │  (container)                  FastAPI + SQLite │──► Slack
                        │                                     │          │──► email
                        └─────────────────────────────────────┼──────────┘
                                                              ▲
  Windows PCs / servers ── Windows agent ──POST /ingest (TLS)─┘
  (later: Linux, PaaS log drains, cloud scanners)
```

- **Inputs:** *sources* push normalized events to one endpoint, `/ingest`.
- **Processing:** the collector validates, stores, then runs rules over each event.
- **Outputs:** **alerts** (attacks that happened) and **findings**
  (misconfigurations that exist now), delivered instantly or in a daily digest.

---

## Components

| Component | Runs where | Responsibility | Talks to |
| --- | --- | --- | --- |
| **Collector** (`collector/`) | Server, `collector` container | Authenticate, validate, store, detect, notify, serve `/findings` | SQLite file; Slack/SMTP (outbound) |
| **Rule engine** (`collector/detections/`) | Inside the collector | Detection rules → alerts; posture rules → findings and their lifecycle | SQLite (same transaction as ingest) |
| **Notifier** (`collector/alerting/`) | Inside the collector | Route by severity, escape text, send after commit | Slack webhook, SMTP |
| **Digest** (`collector/digest.py`) | Inside the collector (scheduled), or CLI | Daily summary of open findings, fixes and alerts | SQLite (read), notifier |
| **Web checker** (`agent/web_checker.py`) | Server, `webcheck` container | HTTP, TLS, headers, exposed files, ports, SPF/DMARC, domain expiry | Monitored sites, DNS, RDAP; collector |
| **Windows agent** (`agent/windows_agent.py`) | Each monitored Windows machine | Read Security log + Sysmon, map to normalized events | Collector only |
| **Shipper** (`agent/shipper.py`) | Library used by agents | Build events, POST in chunks with the agent's key | Collector |
| **Setup scripts** (`scripts/`) | Operator's shell | Generate `.env` with fresh keys; add/remove checked URLs | `.env`, Docker |

Each component has one job and the collector is the only thing that holds
state. Agents are stateless apart from "what have I already sent".

---

## Deployment

```text
 VPS ──────────────────────────────────────────────────────────────
 │  docker compose                                                │
 │  ┌─────────────────────────┐      ┌──────────────────────────┐ │
 │  │ collector (non-root)    │◄─────│ webcheck                 │ │
 │  │ uvicorn :8000           │ http │ only SM_WEBCHECK_KEY;    │ │
 │  │ all keys, Slack, SMTP   │      │ other secrets blanked    │ │
 │  └──────────┬──────────────┘      └──────────────────────────┘ │
 │             │ volume: monitor-data → /app/data/events.db       │
 │   127.0.0.1:8000  (not reachable from the internet)            │
 ───────────────────────────────────────────────────────────────────
     remote agents → need a TLS reverse proxy (Caddy, Phase 4) first
```

- One image, two containers. The checker gets **only its own key**, so a bug
  in the code that parses untrusted websites can't leak the alerting secrets.
- The collector binds to localhost by default. Remote agents are supported
  only behind TLS.
- Without Docker, the same two processes run with `uvicorn` and
  `python agent/web_checker.py`.

---

## Interfaces

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | none | Liveness for the Compose healthcheck |
| `POST /ingest` | `X-API-Key` (scoped) | Batch of up to 500 normalized events |
| `GET /findings?status=open\|resolved\|all` | `X-API-Key` | Current findings and history, as JSON |
| `/docs`, `/openapi.json` | none | Only when `SM_DEBUG=1` |

There is **no endpoint that sends commands to agents**. Data flows one way:
agent → collector → people.

### The normalized event

Every source sends the same shape (`collector/models.py`):

| Field | Notes |
| --- | --- |
| `agent_id`, `host`, `source` | Self-reported by the agent (not trusted for identity) |
| `event_type` | Normalized: `authentication_failure`, `tls_check`, `exposed_files`, … |
| `timestamp`, `user`, `source_ip`, `process`, `message` | Optional, length-capped, no control characters |
| `raw` | Original fields from the source, ≤ 64 KB |

The collector adds `received_at` and `ingest_source` (the **key name** that
sent it, which is what identifies the sender). A rule written against
`authentication_failure` works for Windows today and Linux SSH tomorrow.

---

## Data model

One SQLite file in WAL mode.

```text
events  (append-only: UPDATE/DELETE blocked by triggers)
  id, timestamp, received_at, ingest_source, agent_id, host, source,
  event_type, user, source_ip, process, message, raw(JSON)
        │ evaluated by rules
        ▼
alerts                                  findings
  id, created_at, rule_id,                id, rule_id, entity, severity, status,
  technique, severity, entity,            title, detail, fix, first_seen, last_seen,
  title, detail, fix                      resolved_at, resolved_by, resolved_event_id
  (dedup: rule_id+entity+time)            (unique: one OPEN row per rule_id+entity)
```

- **events** is the evidence log. It is never edited.
- **alerts** is a record of incidents. Cooldown per `(rule_id, entity)`.
- **findings** is a state machine: `open → (worse) → resolved`, and a new
  row opens if the problem comes back. Resolved rows are kept as history.
- Schema changes are additive and applied at startup (new columns only).

---

## Key design decisions

| # | Decision | Why | Trade-off we accept |
| --- | --- | --- | --- |
| D1 | **SQLite, not Postgres/Elastic** | Zero ops, one file to back up, fits 512 MB | One writer; tens of events/sec, not thousands |
| D2 | **Agents push; the collector never connects in** | Monitored machines open no ports; a compromised collector can't reach the fleet | Can't pull on demand; silent agents need heartbeat alerts (Phase 4) |
| D3 | **One normalized event schema** | Rules are written once for every source | Source-specific detail lives in `raw` |
| D4 | **Alerts and findings are separate** | Attacks are moments; misconfigurations are states. Mixing them causes alert fatigue | Two code paths (`Rule` vs `PostureRule`) |
| D5 | **Rules run synchronously inside ingest** | No queue or worker to run; the agent gets the result in the response | A slow rule slows ingest; fine at our volume |
| D6 | **Notify after commit** | A Slack/SMTP outage can't lose evidence | A crash between commit and send can drop one message |
| D7 | **Keys scoped by name to event types** | A stolen laptop key can't forge the events that close findings (TM-04) | Scopes are config, not a full permission system |
| D8 | **Append-only events via triggers** | Attackers delete logs first; make it visible and hard | Retention needs archive files, not deletes (Phase 4) |
| D9 | **Outside-in checks first** | Works for startups with no servers (PaaS); needs no install on targets | Sees only what the internet sees |
| D10 | **Wrap mature open-source scanners** (Prowler, Trivy, gitleaks) rather than rewrite them | Better coverage, less to maintain | Their output must be mapped to our plain-language findings |
| D11 | **Pinned dependencies, small set** | Reproducible, auditable builds | Upgrades are manual |

---

## Quality attributes

| Attribute | How it's met today | Limit / next step |
| --- | --- | --- |
| **Security** | See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) | TLS, read-only key, hash chain: Phase 4 |
| **Reliability** | Compose healthcheck, `restart: unless-stopped`, WAL mode | Agents don't buffer when the collector is down (Phase 4) |
| **Performance** | Single process; per-key rate limit 10,000 events/min | Designed for one startup, not a fleet of thousands |
| **Storage** | Indexed lookups for rule windows | Grows forever until retention/archives (Phase 4) |
| **Operability** | One config file, one data file, console logs | Web UI (Phase 4) |
| **Testability** | Tests run the real app on a throwaway DB; purple-team reps in `atomic-tests/` | `COVERAGE.md` to map detections to ATT&CK (Phase 2) |

---

## How the architecture grows

| Phase | Change | Fits the existing shape because |
| --- | --- | --- |
| 2 | Linux agent, PaaS log-drain endpoint | New sources emit the same normalized events; T1110 works unchanged on SSH |
| 3 | Prowler, Trivy, gitleaks importers | Each becomes a source with its own scoped key, producing posture events → findings |
| 4 | Web UI with login, Caddy TLS, disk buffering, heartbeats, archives, hash chain | Additions around the collector; the core pipeline stays the same |
| 5 | Sigma rule loader | Sigma rules compile to detection `Rule`s over normalized events |

If a single SQLite file ever becomes the bottleneck, the storage layer
(`collector/db.py`) is the only module that talks SQL, so swapping it is
contained. We don't plan to until a real user needs it.
