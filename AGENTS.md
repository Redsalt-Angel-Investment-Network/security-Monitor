# AGENTS.md: guide for AI coding agents

These are instructions for AI agents (Claude Code, Codex, Cursor, Copilot and
others) working in this repository. Human contributors are welcome to read
them too. Read this file before you change anything.

## What this project is

security-monitor is an open-source, self-hosted security monitor for startups
with no security team. Agents push normalized events to a FastAPI collector.
The collector stores them in append-only SQLite, runs rules over them, and
sends **alerts** (attacks that happened) and **findings** (misconfigurations
that exist now, which close themselves once fixed). Every message includes the
fix, in plain language.

Read these first, in this order:

| Doc | Read it for |
| --- | --- |
| [FEATURES.md](FEATURES.md) | Scope, users, principles, **non-goals** |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data model, design decisions |
| [HOW_IT_WORKS.md](HOW_IT_WORKS.md) | One event end to end; **how to add checks, rules and agents** |
| [THREAT_MODEL.md](THREAT_MODEL.md) | How the monitor itself can be attacked (TM-xx ids) |
| [SECURITY.md](SECURITY.md) | Self-protections and operator checklist |
| [ROADMAP.md](ROADMAP.md) | What's done, what's next, phase gates |
| [RUNBOOKS.md](RUNBOOKS.md) | One entry per rule: confirm it's real, then fix |

## Commands

```bash
python -m venv .venv && .venv\Scripts\activate     # Linux/mac: source .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -v            # run before AND after every change
uvicorn collector.main:app --port 8000             # collector (needs keys: run scripts/setup.py)
python agent/web_checker.py --once                 # one round of outside-in checks
python agent/simulate.py --failures 6              # fire a test brute-force alert
python -m collector.digest                         # preview the daily digest
docker compose up -d --build                       # full stack
```

The Docker image uses Python 3.13. Tests use only the standard library's
`unittest`, so there is no pytest. They run the real app against a throwaway
database and finish in under a second. All tests must pass before you finish.

## Layout

- `collector/`: the API server. `main.py` holds the endpoints and ingest
  checks, `config.py` the settings, key scopes and limits, `models.py` the
  `Event` schema, `db.py` all the SQL, `detections/` the rule engine and
  rules, `alerting/` the notifications, and `digest.py` the daily digest.
- `agent/`: event sources. `shipper.py` is the shared POST client,
  `web_checker.py` does the outside-in checks, `windows_agent.py` reads
  Windows logs, and `simulate.py` sends test events.
- `scripts/`: `setup.py` writes `.env`, `targets.py` manages the checked URLs.
- `tests/test_pipeline.py`: every test lives here.
- `atomic-tests/`: purple-team guides. These are manual lab exercises, not
  automated tests.

## Invariants: do not break these

This is a security tool, and the monitor is itself a target. If a task seems
to need you to break one of these rules, stop and ask the human.

1. **The events table is append-only.** Never drop or weaken the
   `events_no_update` / `events_no_delete` triggers, and never add code that
   updates or deletes events.
2. **The sender's identity comes from the API key, never from the request
   body.** `ingest_source` and `resolved_by` are taken from
   `require_api_key`. Fields like `agent_id`, `host` and `source` are
   self-reported, so never trust them for identity.
3. **Key scopes.** Every posture event type must be in
   `WEB_CHECK_EVENT_TYPES` (`collector/config.py`). The test
   `test_every_posture_rule_is_webcheck_only` enforces this. Never widen the
   default scopes.
4. **Secure by default.** Keep startup refusing missing, placeholder or short
   keys. Keep the collector bound to `127.0.0.1`. Keep `/docs` off unless
   `SM_DEBUG=1`. Keep comparing keys with `hmac.compare_digest`.
5. **Agents push only.** Never add an endpoint or channel that lets the
   collector send commands to an agent or connect to it.
6. **"Couldn't tell" is never "safe".** If a check errors, send nothing for
   that item. Never send a `Passed` result, because it would close a real
   finding.
7. **Treat event text as attacker-controlled.** Keep the length caps and the
   rejection of control characters in `models.py`. Escape everything sent to
   Slack or email.
8. **Messages carry summaries and fixes only.** Never put `raw` event data,
   secrets or full logs into a notification.
9. **Send notifications after the commit.** A Slack or SMTP failure must
   never roll back stored events or raise an error into ingest.
10. **SQL lives only in `collector/db.py`, and is always parameterized.**
11. **Never commit secrets.** `.env` is ignored by git. Use obviously fake
    values in tests and docs (`fake-not-real`, `example.com`).
12. **Only check systems the user owns.** Never add features that scan
    arbitrary third-party targets.

## Conventions

- **Code style:** follow the existing code. Use type hints, small functions
  and the standard library where possible. A comment says *why*, and it
  points to a threat model id (`TM-04`) when it's a security decision.
- **Dependencies:** pin exact versions in `requirements.txt` and add as few
  as possible. Add one only with a stated reason, and prefer wrapping a
  mature tool (Prowler, Trivy, gitleaks) over writing your own scanner.
- **Config:** every setting is an `SM_*` environment variable, read in
  `collector/config.py` and documented in `.env.example`.
- **Rules:** attacks subclass `Rule` and return an `Alert` with an ATT&CK
  `technique`, an `entity` and a `fix`. Misconfigurations subclass
  `PostureRule` and return `Finding` or `Passed` for each entity. Register new
  rules in `engine.py`. The full recipe is in HOW_IT_WORKS.md, under
  "Extending it".
- **Every new rule needs:** tests (a finding opens, stays quiet when seen
  again, then resolves; or an alert fires and is suppressed by the cooldown),
  a `RUNBOOKS.md` entry, a README table row if users will see it, and
  ideally a purple-team guide in `atomic-tests/`.
- **Fix text is written for a developer, not a security expert.** Say what's
  wrong, why it matters, and the exact step that fixes it.
- **Docs use plain language.** Write short sentences, use tables where they
  help, and leave out marketing. Never promise "you're secure". Say what is
  and isn't checked.

## Scope

Check [FEATURES.md](FEATURES.md) before you build something. Its **non-goals**
are deliberate decisions: no SIEM or log search, no auto-remediation, no
remote control of agents, no "security score", and no scanning of targets the
user doesn't own. Don't add these, even when they look helpful. Work follows
the phase order in ROADMAP.md, and a phase starts only after the previous
gate passes.

## When you finish a change

- [ ] `python -m unittest discover -s tests` passes
- [ ] New settings are in `.env.example`; new event types are scoped in `config.py`
- [ ] Docs are updated: README table, RUNBOOKS, HOW_IT_WORKS, and ROADMAP ticks
- [ ] If the change touches auth, ingest, storage or notifications, re-read
      THREAT_MODEL.md and update it when a risk changes
- [ ] No secrets, real customer domains or personal data in code, tests or docs

## Git

- Work on `main` only when the maintainer asks. Otherwise use a branch.
- Commit only when asked, and never push without the maintainer's go-ahead.
- Commit messages use the imperative mood and say what changed and why.
- **Do not add AI attribution** to commits or pull requests: no
  `Co-Authored-By: <AI>` trailers and no "Generated with …" lines.
