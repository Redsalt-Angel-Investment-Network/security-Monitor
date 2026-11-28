# Security policy

security-monitor is a security tool, so it will be attacked. This page says
how to report a vulnerability, what we promise in return, how the monitor
protects itself, and what you must do to run it safely.

For the full analysis of threats to the monitor, see
[THREAT_MODEL.md](THREAT_MODEL.md).

---

## Reporting a vulnerability

**Please don't open a public issue for a security problem.**

Report it privately through GitHub: on the repository page, open the
**Security** tab, then click **Report a vulnerability**. Only the maintainers
can see the report.

Please include:

- what an attacker can do, and what they need first (a key? network access? nothing?)
- the version or commit you tested
- steps to reproduce, or a proof of concept against **your own** lab install
- any fix you'd suggest

### What we promise

| Step | Target |
| --- | --- |
| Confirm we received your report | 3 working days |
| First assessment (real or not, how severe) | 10 working days |
| Fix or mitigation for critical/high issues | 30 days, or we tell you why not |
| Public advisory | After a fix ships, crediting you unless you'd rather not be named |

This is a small open-source project run part-time. We'll be honest about
timelines rather than promise what we can't keep.

### Safe harbour

We won't take action against good-faith research that:

- tests only installs you own or have written permission to test
- doesn't access, change or keep other people's data
- doesn't degrade service for others (no load or DoS testing on shared systems)
- gives us reasonable time to fix before public disclosure

### In scope

- The collector (`collector/`): authentication, key scopes, ingest
  validation, storage, rules, notifications
- The agents (`agent/`) and the setup scripts (`scripts/`)
- The Docker image and `docker-compose.yml`
- Anything that makes the monitor **lie** (close a real finding, hide an
  attack), **leak** (keys, findings, event data) or **go silent**

### Out of scope

- Findings that need root on the collector host already (see "Accepted
  risks" in the threat model)
- Missing hardening that is already listed as planned in
  [THREAT_MODEL.md](THREAT_MODEL.md) or [ROADMAP.md](ROADMAP.md), unless you
  show a new way to exploit it
- Vulnerabilities in third-party dependencies with no demonstrated impact
  here (please report those upstream)
- Things the monitor doesn't claim to detect. Coverage gaps are welcome as
  normal issues

---

## Supported versions

| Version | Supported |
| --- | --- |
| `main` (collector v0.3.x) | Yes |
| Older commits | No. Please update to `main` |

Until v1.0, fixes land on `main` only. There are no backports.

---

## How the monitor protects itself

| Protection | Where |
| --- | --- |
| Refuses to start with a missing, placeholder or short (< 24 chars) key | `collector/config.py` |
| One random key per source; revoke one without touching the rest | `scripts/setup.py`, `SM_API_KEYS` |
| Keys compared in constant time | `collector/main.py` |
| Keys scoped to event types: only the web checker's key can send the events that open and close findings | `config.may_send`, `SM_KEY_SCOPES` |
| Every event records which key sent it; every resolved finding records what closed it | `events.ingest_source`, `findings.resolved_by` |
| Critical/high findings closing are announced instantly, as a tripwire | `collector/alerting/notifier.py` |
| Request body ≤ 16 MB, ≤ 500 events per batch, `raw` ≤ 64 KB, per-key rate limit | `collector/main.py`, `collector/models.py` |
| Event fields length-capped, control characters refused | `collector/models.py` |
| Attacker-controlled text escaped in Slack, one-line email subjects | `collector/alerting/notifier.py` |
| Event log is append-only (database triggers) | `collector/db.py` |
| Parameterized SQL only | `collector/db.py` |
| Agents push; the collector never connects to them | design, see [ARCHITECTURE.md](ARCHITECTURE.md) |
| Messages carry a summary and the fix, never raw events | `collector/alerting/notifier.py` |
| API docs off unless `SM_DEBUG=1` | `collector/main.py` |
| Container runs as non-root; web checker gets only its own key | `Dockerfile`, `docker-compose.yml` |
| Pinned dependencies, small set | `requirements.txt` |

---

## Running it safely (operator checklist)

You host it, so part of its security is yours.

- [ ] **Generate keys with `python scripts/setup.py`.** Never reuse a key
      across sources, and never commit `.env`.
- [ ] **Keep the collector on `127.0.0.1`** (the default). To accept agents
      from other machines, put it behind a TLS reverse proxy (e.g. Caddy)
      first. Never send API keys over plain HTTP across the internet.
- [ ] **Lock down `.env`** so only the account running the monitor can read
      it (`chmod 600 .env` on Linux).
- [ ] **Patch the host.** Keep the OS, Docker and this repo up to date.
- [ ] **Back up `data/` (or the `monitor-data` volume)** somewhere off the
      server. It's your evidence after an incident.
- [ ] **Treat a surprise "RESOLVED" message as a possible attack.** If nobody
      fixed it, check `resolved_by` in `GET /findings?status=resolved` and
      revoke that key.
- [ ] **Revoke a leaked key** by removing it from `SM_API_KEYS` and
      restarting the collector. Give that source a new key.
- [ ] **Restrict who can run Docker** on the host. Docker access is root access.
- [ ] **Check only what you own** or have written permission to test.
- [ ] **Get consent** before running an endpoint agent on anyone else's
      machine, and collect only what you need (see
      [agent/README.md](agent/README.md)).

---

## Known limitations

We'd rather you know these than discover them:

- **No TLS built in yet.** Planned for Phase 4 (Caddy in Compose).
- **Every key can read `GET /findings`.** A read-only key is planned (TM-11).
- **A stolen web checker key can still forge web results.** The instant
  "resolved" notice is the tripwire for now.
- **Someone with root on the host can change findings and alerts.**
  Hash-chaining and off-box copies are planned (Phase 4).
- **A stopped agent looks the same as a quiet one.** Heartbeat alerts are
  planned (Phase 4).
- **Events are kept forever.** They may contain usernames and IP addresses.
  Retention is planned (Phase 4). Until then, plan for your data-protection
  obligations.
- **It checks only what it checks.** A quiet monitor is not proof that
  you're secure. See [FEATURES.md](FEATURES.md) for what's covered.
