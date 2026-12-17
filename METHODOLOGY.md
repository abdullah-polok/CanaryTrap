# CanaryTrap: methodology

Covers both briefs: Secure Software Development (due Sun 20 Dec, 3:00 PM) and Secure DevOps (due Wed 23 Dec, 9:00 AM).

**Method used:** requirements → design → threat model → build → attack and test → DevOps → verify.
Each phase below says what was done, why, and what you should understand.

---

## Phase 0: Requirements and idea

**Idea.** A *honeytoken* is bait that no honest person should touch. CanaryTrap creates a decoy link. You plant it (for example in a fake passwords file). If anyone opens it, the owner sees an alert with time, IP and browser. It is a small form of *deception technology*.

**One sentence for the sheet:** CanaryTrap is a Flask app that creates decoy links and alerts the owner when someone opens one.

**Requirement → where it is met**

| Requirement | Where |
|---|---|
| At least 5 routes | `/`, `/login`, `/logout`, `/traps`, `/traps/<id>`, `/traps/<id>/delete`, `/t/<key>` |
| Flask, Jinja, SQLite, pytest | `app.py`, `templates/`, `test_app.py` |
| 3 new concepts, OFF and ON | CSRF, rate limiting, security headers |
| Invented data only | Test users `alice` and `bob` |

> **Check before submitting:** I have not seen your slides or module descriptor. Confirm that CSRF, rate limiting and security headers are not in them. If one is, it does not count as new.

## Phase 1: Design

**Files** (same layout as the lab project)

| File | Job |
|---|---|
| `app.py` | The app: settings, the 3 defences, helpers, routes |
| `init_db.py` | Makes a fresh database with invented data |
| `templates/` | One plain HTML page each (Jinja) |
| `test_app.py` | 14 tests |
| `attacks/` | The attacks and a small attacker website, for your own localhost only |

**Database**
- `users`: username, password_hash
- `traps`: owner, name, note_encrypted, secret_key
- `alerts`: trap, time, IP, user_agent

**Main flow:** log in → create trap → plant link → intruder opens `/t/<key>` → alert saved → owner reads it.

**Accounts:** there is no sign-up page. `init_db.py` creates `alice` and `bob`, like the lab's fixed student records. That keeps the app small.

**How to read `app.py`** (top to bottom, 6 numbered blocks)
1. Secrets from `.env`
2. Secure session cookie settings
3. The three new defences, each with a demo switch
4. One error page
5. Two helpers: `run_sql` (safe database queries) and `get_my_trap` (owner check)
6. Routes: login, logout, list and create traps, one trap, delete, and the decoy link

**What follows the lab:** flat `app.py`, `run_sql` with `try/finally`, `re.fullmatch`, Fernet `box`, `.env` with `load_dotenv`, HTTPS with `ssl_context="adhoc"`, 403 for another user's record.

## Phase 2: Threat model

### Data-flow diagram

```mermaid
flowchart LR
  U[User browser]
  I[Intruder or attacker page]
  subgraph TB1[Trust boundary: the server]
    A((Flask app))
    subgraph TB2[Trust boundary: data at rest]
      D[(SQLite database)]
    end
    E[/.env secrets/]
    L[/Logs/]
  end
  U -- login, forms, session cookie --> A
  A -- HTML pages --> U
  I -- decoy link, forged requests, password guesses --> A
  A <-- parameterized queries --> D
  E -- keys at start-up --> A
  A -- events --> L
```

Everything crossing from a browser into the app is untrusted, including the `User-Agent` text.

### STRIDE, ranked
Score = likelihood (1–3) × impact (1–3).

| # | STRIDE | Threat | L×I | Decision | Control |
|---|---|---|---|---|---|
| 1 | Spoofing | Password guessing on login | 3×3=9 | Mitigate | Rate limit, hashed passwords |
| 2 | Tampering | Forged request deletes a trap (CSRF) | 2×3=6 | Mitigate | CSRF token, SameSite cookie |
| 3 | Information disclosure | User reads another user's trap | 2×3=6 | Mitigate | `get_my_trap` checks `user_id` |
| 4 | Tampering | SQL injection | 2×3=6 | Mitigate | `?` parameters, allowlists |
| 5 | Tampering | Script in `User-Agent` runs in owner's browser (XSS) | 2×3=6 | Mitigate | Jinja escaping, CSP |
| 6 | Information disclosure | HTTP traffic is read on the network | 2×3=6 | Mitigate | HTTPS (`ssl_context="adhoc"`). A real deployment needs a trusted certificate |
| 7 | Denial of service | Flooding the decoy link fills the database | 2×2=4 | Mitigate | Rate limit on `/t/<key>` |
| 8 | Tampering | Clickjacking the Delete button | 2×2=4 | Mitigate | `X-Frame-Options`, `frame-ancestors` |
| 9 | Information disclosure | Database file is copied | 1×3=3 | Mitigate | Encrypted note, hashed passwords |
| 10 | Elevation of privilege | Debugger lets a visitor run code | 1×3=3 | Remove | Debug off, one error page |
| 11 | Spoofing | A stolen session cookie still works after logout | 1×3=3 | Accept | 30 minute lifetime |
| 12 | Repudiation | User denies deleting a trap | 1×2=2 | Mitigate (partly) | "Trap deleted" log line; logs are not tamper-proof |

## Phase 3: Controls from the course

| Control | How | Where in `app.py` |
|---|---|---|
| Allowlist validation | Input must fully match a pattern of allowed characters | `traps()` |
| Parameterized queries | Data is sent separately from the SQL, so it can't become a command | `run_sql` |
| Debug off, one error page | All errors render `error.html` with no details | `error_page` |
| Safe logging | Logs events and IDs, never passwords or notes | `app.logger` calls |
| Secrets in `.env` | Keys are read from environment variables | top of `app.py` |
| Encrypted field | The note is encrypted with Fernet before saving | `traps`, `trap_detail` |
| Hashed passwords | One-way salted hash; the password is never stored | `init_db.py`, `login` |
| Secure session and logout | HttpOnly, Secure, SameSite=Lax, 30 minutes, cleared on login and logout | settings, `login`, `logout` |
| Own data only | Another user's trap gives 403, a missing one 404 | `get_my_trap`, `traps` |

**Hashing vs encryption (likely question):** a hash can't be reversed, so it suits passwords. Encryption can be reversed with the key, so it suits the note, which the owner must read again.

**Cookie note:** the session cookie is *signed*, not encrypted. The user can read it but can't change it without `SECRET_KEY`. `Secure` means it is only sent over HTTPS, which the app uses.

## Phase 4: The three new concepts

### 4.1 CSRF protection
1. **Threat:** Tampering. Another website makes your browser send a request while you are logged in.
2. **How it works:** every form carries a random token tied to your session. The server rejects a POST without the right token. The attacker's page can't read the token.
3. **Code:** `CSRFProtect(app)`; `csrf_token` hidden field in every POST form.
4. **Test:** `test_if_forged_request_works_with_csrf_off`, `test_if_forged_request_is_blocked_with_csrf_on`, and `attacks/csrf.html`.
5. **Cannot stop:** XSS on your own site (the script can read the token), clickjacking (the real form sends the real token), a stolen password.

**Be ready for:** "Doesn't SameSite=Lax already stop this?" Lax blocks cross-**site** POSTs. Ports don't make a different site, so `https://localhost:8000` → `https://localhost:5000` still sends the cookie. (The attacker page must also be HTTPS.) In real life the same applies to a hostile or hacked subdomain.

### 4.2 Rate limiting
1. **Threat:** Spoofing (guessing a password). Also reduces Denial of service on the decoy link.
2. **How it works:** Flask-Limiter counts requests per IP. After 5 login POSTs in a minute it answers 429, even for the right password.
3. **Code:** `limiter = Limiter(...)`; `@limiter.limit` on `login` and `trap_link`.
4. **Test:** `test_if_guessing_works_with_rate_limit_off`, `test_if_guessing_is_blocked_with_rate_limit_on`, and `attacks/bruteforce.py`.
5. **Cannot stop:** guessing from many IPs, slow guessing under the limit, a leaked password that works first time. Counters are in memory: they reset on restart and each Pod counts separately.

### 4.3 Security headers
1. **Threat:** Tampering through clickjacking. The attacker lays your real page over a fake button.
2. **How it works:** `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` tell the browser never to show the page in a frame. CSP `default-src 'self'` also blocks inline and outside scripts.
3. **Code:** `add_security_headers`.
4. **Test:** `test_if_page_can_be_framed_with_headers_off`, `test_if_framing_is_forbidden_with_headers_on`, and `attacks/clickjack.html`.
5. **Cannot stop:** CSRF, attacks on non-browser clients, the XSS bug itself (CSP only limits the damage).

**Be honest:** your live demo proves the clickjacking part. XSS is already stopped by Jinja escaping, so don't claim the demo shows CSP stopping XSS.

## Phase 5: Testing and evidence

Run `python -m pytest -v`. Result when I ran it: **14 passed**.

### Evidence table
I ran these attacks in Chromium against the app. **Run them yourself and take your own screenshots.**

| Test | Expected | Before (OFF) | After (ON) |
|---|---|---|---|
| Forged delete from port 8000 | Blocked | Trap deleted | Error 400, trap stays |
| 10 password guesses | Blocked | 10th guess logs in | 429 from the 6th guess |
| Clickjacking page | Not framed | Click deletes the trap | Page does not load in the frame |

### Demo script
**Setup.** Terminal 1: `python init_db.py`, then `python app.py`. Terminal 2: `python attacks/evil_server.py`.
Open `https://localhost:5000` and `https://localhost:8000/csrf.html` once each and accept the certificate warning. Always use `localhost`, not `127.0.0.1`.

To switch defences, edit `.env` (`DEFENCE_...=off`), stop the app, run `python init_db.py`, start again. `init_db.py` makes alice's trap number 1, which the attack pages target.

1. **CSRF:** log in as alice → open `https://localhost:8000/csrf.html` → click → check "My traps".
2. **Clickjacking:** fresh database, log in → open `https://localhost:8000/clickjack.html` → click the button.
3. **Brute force:** restart the app (clears the counter) → `python attacks/bruteforce.py DemoPass123!`
4. **The alert feature:** copy a decoy link, open it in a private window, refresh the trap page.

## Phase 6: DevOps

### Step 1: Git and GitHub
Each partner sets their own identity on their own laptop:

    git config user.name "Your Name"
    git config user.email "your-github-email"

Partner A creates a **public** repo, adds B as collaborator, and pushes the app first:

    git init
    git add app.py init_db.py templates requirements.txt .gitignore .env.example
    git commit -m "Add CanaryTrap app"
    git branch -M main
    git remote add origin <your-repo-url>
    git push -u origin main

Then every change goes through a branch and pull request:

    git switch main && git pull
    git switch -c add-tests
    git add test_app.py
    git commit -m "Add pytest tests for controls and new concepts"
    git push -u origin add-tests        # open a PR; the partner reviews and merges

**Suggested split (5 or more commits each).** Read and understand a file before you commit it.

| Partner A | Partner B |
|---|---|
| tests | README |
| `ci.yml` | `attacks/csrf.html` |
| `Dockerfile` | `attacks/clickjack.html` |
| `.dockerignore` | `attacks/bruteforce.py` and `evil_server.py` |
| `k8s/deployment.yaml` | `k8s/service.yaml` |
| | `METHODOLOGY.md` |

Check: `git log --oneline --graph` and the Commits page show both names.

### Step 2: Pipeline
1. GitHub → Settings → Secrets and variables → Actions → new secret `SECRET_KEY`.
2. Merge `ci.yml`. It runs on every push and pull request.
3. After it has run once: Settings → Rules → Rulesets → new branch ruleset for `main`. Enable "Require a pull request" with 1 approval, and "Require status checks" with check `test`. Set it to Active with an empty bypass list.

`permissions: contents: read` is least privilege: a bad dependency in the pipeline can't write to your repo. The tests generate their own `DATA_KEY`, so only `SECRET_KEY` is stored in GitHub.

### Step 3: Docker

    docker build -t myapp:v1 .
    docker run -p 5000:5000 --env-file .env myapp:v1     # open https://localhost:5000

- `HOST=0.0.0.0` lets traffic from outside the container reach Flask.
- `.dockerignore` keeps `.env`, `.git` and `venv` out of the image.
- The app runs as `appuser`, not root.
- The container runs `init_db.py` at start, so each start has fresh test data.
- On a Mac, AirPlay may hold port 5000. Turn AirPlay Receiver off.

### Step 4: Kubernetes

    # minikube only:  minikube image load myapp:v1
    # kind only:      kind load docker-image myapp:v1
    kubectl create secret generic canarytrap-env --from-env-file=.env
    kubectl apply -f k8s/
    kubectl get pods
    kubectl port-forward service/canarytrap 5000:5000
    # second terminal:
    kubectl delete pod <pod-name>
    kubectl get pods -w

A Deployment keeps 2 Pods running and replaces a deleted one. A Service gives them one stable name. If you delete the Pod that port-forward is connected to, run port-forward again. Keep all defence switches `on` in `.env` here.

## Phase 7: Show the four DevOps controls

| Control | Command or action | Expected |
|---|---|---|
| Protected main | `git switch main`, `git commit --allow-empty -m "direct push test"`, `git push origin main` | Rejected. Undo with `git reset --soft HEAD~1` |
| Required check | Branch with `assert False` added to a test, open a PR | Check fails, merge blocked |
| No secret in code | Open the pipeline log, "Run tests" step | `SECRET_KEY: ***` |
| Clean image | `docker run --rm myapp:v1 ls -a` | No `.env` |

## Remaining risks (pick one for the DevOps report)
- **Each Pod has its own SQLite file.** The 2 replicas don't share users, traps or alerts, and data is lost when a Pod is deleted. Fix: one shared database.
- The container uses Flask's development server. Fix: a production server such as gunicorn.
- The HTTPS certificate is self-signed, so users learn to click past warnings.
- The server's access log records decoy link keys. Anyone who reads the logs can trigger false alerts.

## AI log
- **Tool:** Claude. It wrote the code, tests, attack pages, DevOps files and this document.
- **A mistake it made:** the first version did not follow the lab style and ran over plain HTTP, while our labs use HTTPS. It was rewritten after we shared the lab project.
- The briefs ask for a mistake **you** caught, so write down your own as you review and run the project.

## Practise before presenting (without AI)
Try each change, then run the tests.

| Change | Where |
|---|---|
| Allow only 3 login tries per minute | `"5 per minute"` on `login` (then update the test) |
| Allow notes of only 100 characters | note pattern in `traps` |
| Session lasts 10 minutes | `PERMANENT_SESSION_LIFETIME` |
| Limit trap names to 20 characters | name pattern in `traps` |
| Add a header `Referrer-Policy: no-referrer` | `security_headers` |

Questions to answer out loud: Why 403 for another user's trap but 404 for a missing one? What does 403 reveal? (That the number exists.) Why does the decoy link give the same answer for fake keys? What breaks if `DATA_KEY` changes? (Old notes can't be decrypted.) Why is logout a POST?

## What I did not verify
- Docker build and run: the base image could not be downloaded in my environment.
- Kubernetes, GitHub Actions and the ruleset: these need your accounts and laptops.
- Firefox or Safari: the attacks were run in Chromium only.

## Still yours to do
- Register the pair on the sheet.
- Secure Software report (max 4 pages) and DevOps report (max 2 pages), with your screenshots. This file is the source material, not the report.
