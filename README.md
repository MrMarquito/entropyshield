# EntropyShield

**A small gateway that stops sensitive data from leaking out of your apps.**

EntropyShield sits between your application and any outside service (an AI API, a webhook, a logging tool). Every JSON message passes through it first. If the message contains something that should never leave your system, such as an API key, a password-like token, a credit card number, or an email address, EntropyShield either hides that part or stops the message entirely. A live dashboard shows what it caught in real time.

---

## The problem, in plain English

Imagine a developer writes code that sends customer support tickets to an AI service. One day a ticket contains a customer's credit card number. Another day, a debug message accidentally includes a secret API key. Nobody notices until it's too late.

Tools that scan your code catch some of this *before* you ship. But leaks also happen **while the program is running**, with data no scanner ever saw. EntropyShield checks the data at that moment, right before it leaves.

## How it works

For every message, EntropyShield does three things:

1. **Pattern matching.** Looks for data with a known shape: AWS keys, Stripe keys, emails, Social Security numbers, JWTs, and credit card numbers (validated with the Luhn checksum, so random long numbers don't trigger false alarms).
2. **Randomness scoring (Shannon entropy).** Passwords and keys look like random gibberish, and gibberish has a measurably higher "randomness score" than normal words. This catches secrets that have no recognizable format.
3. **A decision:**

| Decision | When | What happens |
|----------|------|--------------|
| **ALLOW** | Nothing suspicious found | Message is forwarded unchanged |
| **MASK** | Personal data found (email, card, SSN, JWT) | Sensitive parts are replaced with `[EMAIL]`, `[CARD]`, etc., then the message is forwarded |
| **BLOCK** | A secret was found (API key, high-randomness token) | Message is **not** forwarded; the caller gets a `403` error |

### The randomness score, briefly

Shannon entropy measures how unpredictable the characters in a string are.

- `"please summarize the report"` scores low, because letters repeat in predictable ways.
- `"aB3xK9mQ2vL7pR4tY8wZ1nC6dF5gH0jS"` scores high, because every character looks random.

Scores depend on string length and character set, so the thresholds are tuned per type (for example, hex strings need at least 32 characters). See `_is_secret` in `detectors.py`.

## Architecture

```mermaid
flowchart LR
    A[Your app / curl] -->|JSON request| B

    subgraph B[EntropyShield gateway]
        direction TB
        B1[1. Pattern detectors<br/>keys, email, SSN, JWT, card] --> B2[2. Entropy scorer<br/>flags random-looking tokens]
        B2 --> B3{3. Policy decision}
    end

    B3 -->|ALLOW / MASK<br/>sanitized JSON| C[Upstream API]
    B3 -->|BLOCK| D[403 error to caller]
    B3 -.->|event stream<br/>WebSocket| E[Live dashboard]
```

**Files**

| File | Role |
|------|------|
| `entropy.py` | Shannon entropy calculation |
| `detectors.py` | Pattern matching, entropy checks, walks nested JSON, makes the ALLOW / MASK / BLOCK decision |
| `proxy.py` | The FastAPI gateway: receives requests, runs inspection, forwards or blocks, broadcasts events |
| `dashboard.html` | Live web dashboard (raw vs. redacted payloads side by side) |
| `mock_upstream.py` | A fake destination server that echoes what it receives, so you can demo offline |
| `bench.py` | Measures how long inspection takes |

The dashboard feed is decoupled from request handling: events go into a queue, and if the queue is full they are dropped. Slow dashboards never slow down real traffic.

## Quick start (Windows 11)

You need **Python 3.12+** and **Git**.

```powershell
git clone https://github.com/MrMarquito/entropyshield.git
cd entropyshield
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> If PowerShell blocks the activate script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and try again.

**macOS / Linux:** use `source .venv/bin/activate` instead of the activate line above.

### Run it

Open two terminals (both with the virtual environment activated).

Terminal 1, the fake upstream:

```powershell
uvicorn mock_upstream:app --port 9000
```

Terminal 2, the gateway:

```powershell
uvicorn proxy:app --port 8000
```

Then open **http://localhost:8000** in your browser to see the dashboard.

To point at a real service instead of the mock, set the `UPSTREAM` environment variable:

```powershell
$env:UPSTREAM = "https://your-service.example.com"
uvicorn proxy:app --port 8000
```

### Try it

Create three small files.

`benign.json`
```json
{"user": "alice", "message": "Please summarize the Q3 report"}
```

`pii.json`
```json
{"email": "jane@example.com", "card": "4111 1111 1111 1111", "note": "refund"}
```

`secret.json`
```json
{"debug": "auth failed", "token": "aB3xK9mQ2vL7pR4tY8wZ1nC6dF5gH0jS"}
```

Send them through the gateway. On Windows PowerShell, use `curl.exe`, because plain `curl` is a different command:

```powershell
curl.exe -X POST http://localhost:8000/v1/chat -H "Content-Type: application/json" -d "@benign.json"
curl.exe -X POST http://localhost:8000/v1/chat -H "Content-Type: application/json" -d "@pii.json"
curl.exe -X POST http://localhost:8000/v1/chat -H "Content-Type: application/json" -d "@secret.json"
```

**Expected results**

| File | Decision | What you'll see |
|------|----------|-----------------|
| `benign.json` | ALLOW | Upstream receives the message unchanged |
| `pii.json` | MASK | Upstream receives `[EMAIL]` and `[CARD]` instead of the real values |
| `secret.json` | BLOCK | You get a `403` and nothing reaches upstream |

Each request also appears on the dashboard with its decision, findings, and processing time.

## Measuring performance

```powershell
python bench.py
```

This prints the median (p50) and 99th-percentile (p99) time to inspect a payload on your machine. Note that this measures **only the inspection step**, not the full network round trip through the proxy.

Results on the developer's machine: _paste your `bench.py` output here_.

## Known limitations

This is a learning and portfolio project, not a production security product. Please read this before trusting it with real data.

**Detection**
- **Heuristics make mistakes.** Some legitimate strings (long IDs, hashes) may be flagged, and some real secrets may slip through. Thresholds are tuned for common cases, not guaranteed.
- **Encoded secrets can evade it.** A key that is Base64-encoded, split across fields, or otherwise disguised may not be caught.
- **Only values are scanned, not JSON keys.** A secret used as a field *name* is not inspected.
- **Limited pattern coverage.** Only AWS access keys, Stripe keys, JWTs, emails, US-style SSNs, and Luhn-valid card numbers have dedicated patterns. Other providers' keys are caught only if their randomness score is high enough.
- **Non-English and non-US formats** (phone numbers, national IDs, addresses) are not covered.

**Gateway behavior**
- **JSON only.** Requests that aren't valid JSON are rejected with a 400 error.
- **Requests only.** Responses coming back from the upstream are not inspected.
- **POST, PUT, and PATCH only.** Other HTTP methods are not handled.
- **Headers and query strings are not forwarded.** For example, an `Authorization` header sent by your app will not reach the upstream, so authenticated real-world APIs need this added.
- **No streaming.** The whole request body is read into memory before inspection.
- **Single process, no persistence.** Events live in memory and disappear on restart. There is no audit log on disk.

**Dashboard**
- **It shows raw, unredacted payloads.** This is for demo purposes. In any real deployment, never broadcast the original secrets; show only the redacted version.
- **No authentication.** Anyone who can reach port 8000 can open the dashboard and see events.
- **Needs internet for styling.** The dashboard loads Tailwind CSS from a CDN.

## Ideas for next steps

- Inspect upstream responses as well as requests
- Forward headers and query strings safely
- Configurable rules and thresholds via a YAML file
- Persistent, redacted audit log
- Authentication for the dashboard
- Automated tests for each detector (`pytest`) and a CI workflow

## License

MIT
