# Product scope and features

**Last reviewed:** 2026-11-28 (Phase 1)

This page says what security-monitor is for, who it's for, what it does today,
what's coming, and what it will **not** do. For the delivery plan, see
[ROADMAP.md](ROADMAP.md).

---

## The problem

Early-stage startups get breached through ordinary mistakes: a leaked `.env`,
a database open to the internet, an expired certificate, a public bucket, a
brute-forced login. They have no security team, and commercial monitoring
(SIEM, CSPM, EDR) costs more than they can spend and sends more alerts than
they can read.

## The product, in one sentence

An open-source, self-hosted monitor that tells a startup **what is wrong and
how to fix it**, in plain language, on a $5–10/month server.

## Who it's for

| | |
| --- | --- |
| **Primary user** | A developer or technical founder at a startup with 2–30 people and no security staff |
| **Their stack** | Websites and APIs, often on PaaS (Vercel, Render, Heroku) or a few VPSs, one cloud account, a handful of laptops |
| **What they want** | To hear about the few things that matter, with steps they can follow the same day |
| **What they don't have** | Time to tune rules, budget for tooling, or someone to watch a dashboard |

**Not for (yet):** companies with a SOC, regulated environments that need
certified tooling, or fleets of hundreds of machines.

## Product principles

1. **Every message has a fix.** If the reader can't act on it, we don't send it.
2. **Quiet by default.** A finding is announced once, stays open quietly, and
   closes itself when it's fixed. Attacks alert once per incident.
3. **Cheap and simple.** One small server, one command to install, one config file.
4. **Outside-in first.** Most checks need nothing installed on what's checked.
5. **Never claim "you're secure".** We say what we checked, and that's all.
6. **The monitor must not become the weak spot.** See [SECURITY.md](SECURITY.md).
7. **Only your own systems.** It's a monitor, not a scanner for other people's sites.

---

## Features today (v0.3.0)

### Outside-in checks (web checker, nothing to install on targets)

| Feature | What it catches | Severity |
| --- | --- | --- |
| Exposed secrets | `/.env`, `/.git/HEAD`, `/.git/config` downloadable (content-checked, so SPA catch-all pages don't false-alarm) | critical |
| Open databases and admin services | Redis, MongoDB, Elasticsearch, Docker API | critical |
| | Postgres, MySQL, SQL Server, Memcached, RDP | high |
| TLS certificate | Invalid, or expiring within 7 / 21 days | critical / high / medium |
| Uptime | Site down on two checks in a row | high |
| Domain expiry | Expiring within 14 / 30 days (RDAP) | high / medium |
| Email spoofing | SPF and DMARC missing or weak | high … low |
| Security headers | Missing HSTS, CSP, etc.; `Server`/`X-Powered-By` leaking versions | medium / low |

### Attack detection (agents)

| Feature | Source | Mapped to |
| --- | --- | --- |
| Brute-force logons (5 failures in 5 minutes) | Windows agent (Security 4625) | MITRE ATT&CK T1110 |
| Logons, process starts, network connections collected for future rules | Windows Security log + Sysmon | — |

### Findings and alerts

- **Findings** (things that are wrong now): open → worse → resolved,
  automatically, as checks run. One open finding per problem.
- **Alerts** (things that happened): one per incident, with a cooldown.
- Every rule has plain-language *what this means* and *how to fix*, plus a
  runbook in [RUNBOOKS.md](RUNBOOKS.md).

### Notifications

- High and critical: **instantly** to Slack and/or email.
- Everything else: a **daily digest** of open findings (worst first), what was
  fixed in the last 24 hours, and recent alerts.
- A critical/high finding closing is announced instantly, naming the key that
  closed it.

### Setup and operation

- `python scripts/setup.py` asks a few questions and writes `.env` with fresh keys.
- `docker compose up -d --build` runs the collector and web checker.
- `python scripts/targets.py add|remove|list` changes what's checked.
- `GET /findings` returns findings as JSON.

### Built-in self-protection

Scoped per-source keys, append-only event log, input limits, escaped
messages, push-only agents. Details in [SECURITY.md](SECURITY.md).

---

## Coming next

| Phase | Features | Gate |
| --- | --- | --- |
| **1** (finishing) | Purple-team test of exposed `.env` + open Redis; first pilot startup | Pilot runs it 2 weeks and fixes a real finding |
| **2** Linux + PaaS | Linux agent (SSH logins), T1110 on SSH, new-IP login (T1078), Linux posture (`sshd` password/root login, pending updates), PaaS log drain, web attack rules (401/403 spikes, path traversal, SQL injection probes) | ≤ 1 false alert a week |
| **3** Cloud + code | AWS checks via Prowler (root MFA, old keys, public buckets, open security groups, CloudTrail), dependency/container CVEs via Trivy or OSV, secrets in git history via gitleaks | Cloud findings in plain language |
| **4** Self-host ready | Web UI with login, built-in TLS, agent buffering, missing-heartbeat alerts, retention and archives, hash-chained log, tested backup/restore | New user installs in < 30 min |
| **5** Broaden | Sigma rules, Windows server polish, laptop posture (disk encryption, updates, firewall, screen lock), maybe a hosted option | — |

---

## Out of scope (non-goals)

We say no to these on purpose, to stay cheap, simple and quiet:

| Not doing | Why | Instead |
| --- | --- | --- |
| Full SIEM / log search | Big storage, needs analysts | Keep only what rules need; summaries out |
| EDR, blocking or auto-remediation | Risky; a monitor that changes systems is a bigger target | Tell you the fix; you apply it |
| Commanding agents remotely | Would make the collector a pivot into your fleet | Agents push only |
| Scanning sites you don't own | Legal and ethical risk | Only configured targets; ownership checks planned |
| Writing our own vulnerability scanners | Mature open-source tools exist | Wrap Prowler, Trivy, gitleaks |
| Compliance certification (SOC 2, ISO 27001) | Not a compliance product | Findings may help you prepare |
| Monitoring employees' behaviour | Privacy; it's not what startups need | Laptop *posture* only, with consent |
| Hundreds of rules | Alert fatigue | Few high-confidence rules, each purple-team tested |
| A "you're secure" score | False comfort | Show what was checked, and what wasn't |

---

## How we know it works

- **For users:** a pilot fixes a real problem it found, gets ≤ 1 false alert
  a week, and installs it in under 30 minutes. These are the roadmap gates.
- **For detections:** every rule has automated tests and a purple-team rep in
  `atomic-tests/`: run the real attack or misconfiguration in a lab and watch
  it fire, then resolve.
