# Runbooks — what to do when something fires

One entry per rule. Each has the same three steps:

1. **Confirm it's real.** Check by hand before changing anything. It takes a
   minute and catches the rare false alarm.
2. **Fix it.**
3. **Watch it close.** Findings close by themselves on the next check: within
   5 minutes for site, TLS, header and file checks, 1 hour for ports, 6 hours
   for SPF/DMARC and 24 hours for domain expiry. To check now, run
   `python agent/web_checker.py --once`, which runs every check. If the
   finding doesn't close, the fix didn't take.

The rule id (e.g. `web-exposed-file`) is in every alert, in the digest, and in
`GET /findings`. Commands are shown for PowerShell and for bash; replace
`example.com` with your own site.

---

## Critical

### `web-exposed-file`: `/.env` or `/.git/` downloadable

**Confirm:** open the URL in a private browser window, or run
`curl -s https://example.com/.env | head -3`. It's real if you see
`KEY=value` lines (for `.env`), or `ref: refs/heads/...` or `[core]` (for
`.git`). Your site's normal HTML page means it's a false alarm. Please report
it, because the checker is supposed to tell those apart.

**Fix:**

1. **Block it now.** For nginx, use `location ~ /\.(env|git) { deny all; }`.
   For Apache, use `RedirectMatch 404 /\.(env|git)`. Better still, deploy
   without these files in the web root.
2. **Rotate every secret in the file.** Assume it was downloaded: bots request
   `/.env` on every site, all the time. Blocking the file doesn't un-leak it.
3. **Look for use of those credentials:** database logins from unknown IPs,
   new cloud resources, a jump in your bill.
4. For `.git`, scan the history with `gitleaks detect` and rotate anything it
   finds.

### `net-open-port`: Redis, MongoDB, Elasticsearch or the Docker API open to the internet

**Confirm:** from a machine **outside** your network, run
`Test-NetConnection example.com -Port 6379` (PowerShell) or
`nc -vz example.com 6379` (bash). "Succeeded" or "open" means it's real.

**Fix:**

1. Close the port in the firewall or cloud security group. Allow only your app
   servers' private IPs, or a VPN.
2. Make the service listen on `127.0.0.1` or a private interface, not
   `0.0.0.0`.
3. Turn on authentication.
4. **If it was open with no password, assume the data was read or changed.**
   Look for unknown keys or databases (ransom notes are common) and restore
   from backup if needed.

An open **Docker API (2375)** means an attacker has root on the host. Treat
the machine as compromised and rebuild it.

### `web-tls-certificate`: invalid certificate

**Confirm:** open the site in a browser and read the warning, or run
`openssl s_client -connect example.com:443 -servername example.com`.

**Fix:** depends on the reason.
- **Expired:** renew it now.
- **Wrong name:** the certificate doesn't cover this hostname. Reissue it with
  the right names.
- **Self-signed or missing intermediate:** serve the full chain
  (`fullchain.pem`, not `cert.pem`).

---

## High

### `web-site-down`

**Confirm:** open the site from your phone on mobile data, so you're not
inside your own network.

**Fix:**
- **5xx error:** the app is running but failing. Check its error logs and the
  latest deploy, and roll back if the deploy is the cause.
- **Timeout or connection refused:** the server, DNS or firewall. Check the
  hosting dashboard first.

### `web-tls-certificate`: expires within 7 days

**Confirm:** run `openssl s_client ... | openssl x509 -noout -enddate`.

**Fix:**
1. Renew the certificate by hand now.
2. Find out why auto-renewal stopped. Check `certbot renew --dry-run`, the
   renewal timer or cron job, and whether port 80 is still reachable for the
   ACME challenge.

### `domain-expiry`: within 14 days

**Confirm:** check the expiry date in your registrar's dashboard.

**Fix:**
1. Renew it.
2. Turn on auto-renew.
3. Make sure the card on file is current and the account email is one somebody
   reads.

A domain that lapses takes your site and your email down with it.

### `email-spf`: ends in `+all`

**Confirm:** run `nslookup -type=txt example.com` (PowerShell) or
`dig +short TXT example.com` (bash).

**Fix:** change `+all` to `-all` (or `~all` while you test). `+all` lets any
server on the internet send mail as you.

### `T1110-auth-failure-burst`: possible brute force

**Confirm:** on the machine named in the alert, open Event Viewer → Security,
filter on event ID 4625, and look at the account and source IP.
- One coworker with a saved old password is a false alarm.
- Many attempts from an unknown IP, or attempts on many accounts, is an
  attack.

**Fix:**
1. Block the source IP.
2. Make sure the account has a strong, unique password and MFA.
3. **Look for event 4624 (a successful logon) for that account afterwards.**
   If there is one, someone got in: disconnect the machine and escalate.
4. If the target is RDP, take RDP off the internet and put it behind a VPN.

---

## Medium and low (daily digest)

| Rule | Confirm | Fix |
|---|---|---|
| `web-tls-certificate` (7–21 days left) | Expiry date, as above | Auto-renewal is probably broken; fix it now, while there's time |
| `domain-expiry` (14–30 days left) | Registrar | Renew; turn on auto-renew |
| `email-spf` (missing, duplicate, `?all`) | `dig +short TXT example.com` | One record: `v=spf1 include:<your mail provider> -all` |
| `email-dmarc` (missing, duplicate, `p=none`) | `dig +short TXT _dmarc.example.com` | Start with `v=DMARC1; p=none; rua=mailto:you@example.com`, read the reports for 2 weeks, then move to `p=quarantine` |
| `web-security-headers` | `curl -sI https://example.com` | Add the headers listed in the finding. Add CSP last, starting with `Content-Security-Policy-Report-Only` |

---

## Messages about the monitor itself

### "[RESOLVED] …" for a high or critical finding that nobody fixed

A critical or high finding closing is sent straight away **on purpose**. It's a
tripwire for someone hiding a problem (THREAT_MODEL.md, TM-04).

1. Check the problem by hand, using the "Confirm" step above.
2. **If it's still broken,** a check was forged or is wrong. The message names
   the key that closed it. Find the event:
   `SELECT * FROM findings WHERE status='resolved' ORDER BY resolved_at DESC LIMIT 5;`
   then look up `resolved_event_id` in `events`.
3. If that key shouldn't be sending this, **revoke it**: remove it from
   `SM_API_KEYS` in `.env` and restart the collector. Then give the real
   source a new key from `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

### `[ingest] REFUSED key '…' sending [...]` in the collector log

A key tried to send event types it isn't allowed to send (THREAT_MODEL.md,
TM-01).

- **After an upgrade or a config change,** it's usually a setup mistake. For
  example, the web checker is using the agents' key: set `SM_WEBCHECK_KEY`, or
  give it `--api-key`. For a custom source, add its scope with
  `SM_KEY_SCOPES=name=type|type`.
- **If nothing changed,** treat it as a stolen key being tried. Revoke it as
  above, and check the machine that key belongs to.
