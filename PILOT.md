# Running a pilot

A pilot answers one question: **does a startup with no security team get real
value from this?** The Phase 1 gate is passed when a pilot startup runs the
monitor for 2 weeks and fixes at least one real finding.

Keep private notes about each pilot in `pilots/<name>/` (git ignores it).
Copy [pilots-template.md](pilots-template.md) there to start.

---

## 1. Before the install (about 30 minutes, by message or a short call)

- [ ] **Get written permission.** The web checker sends requests to their
      sites, and the port check probes their servers. Get a short written OK
      (an email is enough) that lists the exact URLs and domains, from someone
      who has the authority to give it. Use the wording at the end of this
      page. Check nothing until you have it.
- [ ] **Decide where it runs.** Recommended: **on their own server**, with
      them as the operator. Their list of weak spots then never leaves their
      infrastructure. If you host it for them, you hold a list of their
      vulnerabilities and their Slack webhook. Say so, agree how you'll
      protect that data, and delete it when the pilot ends.
- [ ] **Collect the basics:**
  - the URLs and APIs to check (production first, then staging)
  - where alerts should go: a Slack channel (webhook) and/or an email address
  - their stack: PaaS (Vercel, Render, Heroku), a VPS, a cloud account,
    Windows machines
  - one named person who reads the alerts and owns the fixes
- [ ] **Set expectations.** It checks a small, specific list (see
      [FEATURES.md](FEATURES.md)). A quiet monitor does not mean they're
      secure. The pilot lasts 2 weeks, with two 15-minute check-ins.
- [ ] **Do your own dry run** on the server type they'll use, from a clean
      clone, following the README exactly. Note every snag you hit.

## 2. The install session (aim for under 30 minutes)

Do it together, with **them at the keyboard** if possible, and you watching.
Write down **every question they ask and every place they hesitate**. Each
one is a docs or UX bug.

1. Server: Docker installed, the repo cloned, `python 3` available for setup.
2. `python scripts/setup.py`: enter their URLs and alert channel.
3. `docker compose up -d --build`
4. `docker compose logs -f collector`: wait for the first round of results
   (under 5 minutes).
5. Send a test alert so they see a message arrive:
   `python agent/simulate.py --failures 6` (with the agents key exported as
   `SM_API_KEY`).
6. Go through any findings together. For each one, open its
   [RUNBOOKS.md](RUNBOOKS.md) entry and agree who will fix it.
7. Note the install time and anything that broke.

Leave the Windows agent out of the first week unless they ask for it. If they
do, get the consent of whoever uses that machine (see
[agent/README.md](agent/README.md)).

## 3. During the two weeks

| When | What |
| --- | --- |
| Day 1–2 | Short check: are messages arriving? Is anything confusing or noisy? |
| Day 7 | 15-minute check-in: what fired, was it real, what got fixed, anything muted? |
| Day 14 | 15-minute wrap-up (questions below), then decide: keep it, or uninstall it |

Between check-ins, log every alert and finding in the pilot notes, marked as
**real**, **false alarm** or **real but not worth fixing**. A false alarm is
a bug. Open an issue for each one, without their domain in it.

## 4. Wrap-up questions

1. Did it find anything you didn't know about? Did you fix it?
2. Was any message confusing, or a fix unclear?
3. Was it too noisy? Did you mute anything?
4. Was the install harder than it should be? What part?
5. What did you expect it to catch that it didn't?
6. Would you keep running it? Would you recommend it to another founder?
7. What's the one thing you'd add? (Check the answer against the non-goals
   in FEATURES.md.)

## 5. Gate check

- [ ] Ran for 14 days
- [ ] At least one real finding was fixed (the finding resolved by itself)
- [ ] False alarms logged (Phase 2 targets ≤ 1 a week)
- [ ] Install time and every question recorded, and docs fixed for each
- [ ] ROADMAP.md: tick "Find a pilot startup", and write down what you learned

## 6. Ending the pilot

If they stop: `docker compose down -v` deletes the containers **and the data
volume**. Run it only after they've confirmed they don't need the history.
Have them revoke the Slack webhook. If you hosted it, delete your copy of the
data and tell them in writing.

---

## Permission wording

> I, **[name, role]** at **[company]**, authorize **[your name]** to run
> security-monitor checks (HTTP, TLS, security headers, exposed-file and
> open-port checks, DNS lookups) against the following systems, which
> [company] owns or controls, from **[start date]** to **[end date]**:
>
> - [https://app.example.com]
> - [example.com]
>
> These checks are read-only, involve no exploitation and are limited to the
> systems above. Either party may stop them at any time. Findings are
> confidential to [company].

This is a plain-language template, not legal advice. If they have a lawyer or
a formal process, use theirs.
