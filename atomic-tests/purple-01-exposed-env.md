# Purple rep 01: an exposed `.env` file

**Goal:** put a fake `.env` on a site you control, then check that the monitor
raises a **critical** finding. Delete the file and check that the finding
**closes by itself**.

**Rule under test:** exposed files (`collector/detections/rules/exposure.py`),
fed by `check_exposed_files()` in `agent/web_checker.py`.

> Everything here runs on `127.0.0.1` on your own machine. Use **fake values
> only** in the lab `.env`, because the point is that this file gets made public.

---

## Set up the VS Code terminals

1. Open the project folder in VS Code.
2. Open a terminal with **Ctrl+`** (backtick), or use **Terminal → New Terminal**.
3. Make sure it's **PowerShell** (the dropdown next to the **+** in the
   terminal panel).
4. You need **three terminals**. Click **+** twice, or press **Ctrl+Shift+5**
   to split them side by side. Rename each one (right-click the tab →
   **Rename**) to `collector`, `victim` and `attacker`.
5. In **each** terminal, activate the venv if the prompt doesn't already start
   with `(.venv)`:

   ```powershell
   .venv\Scripts\activate
   ```

> `.vscode/settings.json` has `python.terminal.useEnvFile: true`, so VS Code
> loads `.env` into new terminals and `$env:SM_API_KEY` is set for you. If you
> changed `.env` recently, close the terminals and open new ones.

---

## Step 1: start the collector (terminal `collector`)

Use a separate test database so lab findings stay out of your real ones:

```powershell
$env:SM_DB_PATH = "data\purple-test.db"
uvicorn collector.main:app --port 8000
```

Leave it running. Findings print here.

## Step 2: build the victim site (terminal `victim`)

```powershell
mkdir ..\purple-lab -Force; cd ..\purple-lab
"<h1>lab site</h1>" | Out-File -Encoding utf8 index.html
"DB_PASSWORD=fake-not-real`nAPI_TOKEN=fake-not-real" | Out-File -Encoding utf8 .env
python -m http.server 8080 --bind 127.0.0.1
```

Check it: open <http://127.0.0.1:8080/.env> in a browser. If you can read
the fake values, the "misconfiguration" is in place.

## Step 3: attack it (terminal `attacker`)

```powershell
python agent/web_checker.py --url http://127.0.0.1:8080 --once --no-ports
```

(`--no-ports` because the port check deliberately skips non-public addresses
like `127.0.0.1`.)

**Expected in terminal `collector`:**

- [ ] A **critical** finding: `/.env` can be downloaded, with a plain-language fix
- [ ] Medium/low findings for missing security headers and a leaked
      `Server: SimpleHTTP/... Python` header. These are real and expected,
      because Python's test server sends none of the headers.
- [ ] A Slack message for the critical finding (if `SM_SLACK_WEBHOOK_URL` is
      set). **It goes to your real channel**, so warn anyone who reads it first.

## Step 4: check the findings list (terminal `attacker`)

```powershell
Invoke-RestMethod http://127.0.0.1:8000/findings -Headers @{"X-API-Key"=$env:SM_API_KEY} | ConvertTo-Json -Depth 5
```

- [ ] The `.env` finding is listed as **open**

## Step 5: fix it and check that it closes

In terminal `victim`, press **Ctrl+C**, then:

```powershell
Remove-Item .env
python -m http.server 8080 --bind 127.0.0.1
```

In terminal `attacker`, run the check again:

```powershell
python agent/web_checker.py --url http://127.0.0.1:8080 --once --no-ports
```

- [ ] A **resolved** notice for `/.env` in terminal `collector` (and Slack)
- [ ] The header findings stay **open**, because nothing fixed them
- [ ] Running step 4 again shows the `.env` finding as resolved

## Step 6: extra rep, the false-alarm check (optional)

Many single-page apps answer every path with `200` and their HTML page. The
checker must **not** flag those. In terminal `victim`:

```powershell
"<html><body>app shell</body></html>" | Out-File -Encoding utf8 .env
```

Run step 3 again.

- [ ] **No** `.env` finding (the content is HTML, not `KEY=value` lines)

## Clean up

- **Ctrl+C** in the `victim` and `collector` terminals
- `cd ..\security-monitor` in terminal `victim`, then `Remove-Item -Recurse ..\purple-lab`
- `Remove-Item data\purple-test.db*`. This deletes only the test database;
  your real one is `data\events.db`.

## Record the result

| Date | Fired? | Resolved? | False alarm on HTML? | Notes |
|---|---|---|---|---|
|  |  |  |  |  |

---

## Next: open Redis (needs a public IP)

`check_ports()` skips private and loopback addresses, so this half needs a
machine on the public internet, such as a cheap VPS for a few hours. That's
written up separately once we pick an approach.
