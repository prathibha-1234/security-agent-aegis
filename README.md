# AEGIS — Autonomous Security Testing Agent

**AEGIS** is a self-hosted, LLM-driven security testing agent for **web applications and
network services**. It is an original Python implementation inspired by the architecture of
[ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0). No ARTEX code was copied — the concepts
(planner/worker loop, dual graph, evidence, scope gates, budgets, untrusted tool output) were
reimplemented from scratch for a lightweight, runnable MVP.

> **Authorized testing only.** Point AEGIS only at systems you own or have explicit written
> permission to test. Scope is enforced on every tool call, and private/loopback targets need
> an explicit `--allow-private` opt-in.

---

## What it does

```
  goal ──► PLANNER (LLM or heuristic) ──► intents (frontier queue)
             ▲                                   │
             │                                   ▼
             │                        WORKER: tool loop (LLM function calling)
             │                                   │
             │                    http_fetch / check_headers / probe_* /
             │                    scan_ports / tls_info / recon_web / run_scanner
             │                                   ▼
             └── graph change ◄── write-back: facts, findings, assets, hints
                                      │
                              SQLite dual graph + evidence store
```

- **Closed loop.** Every write-back wakes the planner; intents are dispatched only for
  uncovered directions; the run converges when the goal is proven or the frontier is empty.
- **Dual graph in SQLite.** A shared *asset graph* (`root_domain / subdomain / ip / service /
  app / endpoint`, auto-deduplicated) plus a per-task *exploration graph* (`goal / intent /
  fact / finding / hint` with `spawns / yields / derived_from / proves` edges). `anchors` link
  exploration nodes to concrete assets — this drives the coverage table in reports.
- **Evidence, not chat logs.** Every HTTP exchange and scanner run is stored with the exact
  request/response; a finding is only accepted if it cites stored `evidence_ids`.
- **Brakes.** Scope gate on every target, approval gate (`auto | rules | interactive`),
  per-task and per-intent token/turn budgets, a per-host noise governor, a retained todolist,
  and nonce-framed untrusted tool output (prompt-injection boundary).
- **Model-agnostic.** Any OpenAI-compatible `/chat/completions` endpoint: OpenAI, gateways,
  LiteLLM, vLLM, Ollama in OpenAI mode.

### How it maps to ARTEX

| ARTEX concept | AEGIS equivalent | Status |
|---|---|---|
| Planner → intents → workers | `planner.py` → `engine.py` → `worker.py` | ✅ |
| Exploration graph + asset graph + anchors | SQLite schema in `db.py` | ✅ |
| Evidence-bound findings / traffic store | `evidence` table + HTTP capture | ✅ |
| Scope gate / target gate | `scope.py` (fail-closed) | ✅ |
| Interception rules (string / regex / argv-prefix) | `guard.ApprovalGate` (substring + argv-prefix) | partial |
| Task/intent budgets + wrap-up | `guard.Budget` | ✅ |
| Untrusted-output boundary | `guard.frame_output` with nonce | ✅ |
| Noise governor / low-and-slow | per-host token pacing in `tools.registry` | ✅ |
| MITM proxy + browser extension + UI | — | not in MVP |
| PostgreSQL + Go single binary | SQLite + Python package | simplified |
| Ghidra sidecar, MCP, task archives | — | roadmap |

---

## Quick start — offline demo (no API key)

Requires Python 3.10+ (tested on 3.13).

```powershell
cd C:\Users\subha\aegis
pip install -r requirements.txt

# 1) Start the deliberately vulnerable local lab (loopback only)
python examples\vulnerable_app.py 8099

# 2) In a second terminal, run the agent in offline mode (real tools, heuristic planner)
python -m aegis run --target http://127.0.0.1:8099 --scope 127.0.0.1 --allow-private --mock `
  --report data/demo-report.md --json data/demo-report.json

# 3) Inspect
python -m aegis tasks
python -m aegis status 1
python -m aegis report 1
python -m aegis graph 1
```

The demo should find reflected XSS, error-based SQLi signal, open redirect, exposed
`.env`/`.git/HEAD`/backups, an unauthenticated admin path and missing security headers —
each with captured HTTP evidence.

## Live dashboard

AEGIS ships a dependency-free web dashboard (stdlib HTTP server + SSE) that reads the same
SQLite database as the CLI. A run started in one terminal streams into the browser live.

```powershell
# read-only monitor of everything already in data/aegis.db
python -m aegis dashboard --open

# also allow starting / stopping scans from the browser
python -m aegis dashboard --allow-launch --open
```

Open `http://127.0.0.1:8787`. The dashboard shows:

- run list with live status, finding counts and target selectors
- KPI strip: status, findings, critical/high split, assets, intents, tokens and LLM calls
- findings as severity-ranked cards; click one for CWE, proof-of-exploitability,
  recommendation and the captured HTTP request/response evidence
- auto-following activity stream (SSE), assets table and an exploration graph
  (goal → intent → fact / finding, dashed anchors to assets)
- optional "New scan" modal with target, goal, pacing, private-target and mock controls

Safety defaults: binds to `127.0.0.1`, scans cannot be launched unless you pass
`--allow-launch`, and `--allow-launch` uses the same scope gate, approval rules and budgets
as the CLI.

For a resume/demo deployment (read-only, safe to share behind HTTPS):

```powershell
# 1) make a sanitized demo DB copy (contains only the runs you want to show)
copy data\aegis.db data\demo.db

# 2) serve it read-only with an access token
python -m aegis dashboard --demo-db data/demo.db --read-only --auth-token "LONG_RANDOM_TOKEN" --host 127.0.0.1 --port 8787
```

Auth notes: `--auth-token` protects pages, API and the SSE stream (login sets an HttpOnly
session cookie). Use a long random token. Put the server behind HTTPS (reverse proxy or a
trusted tunnel) before exposing it outside localhost; the cookie is marked `Secure`
automatically for non-loopback binds (or pass `--secure-cookie`). Non-loopback +
`--allow-launch` is refused unless you also pass `--allow-public-launch`.

## Real LLM run

```powershell
python -m aegis init          # creates .env and config.yaml from examples
# Edit .env: OPENAI_BASE_URL, OPENAI_API_KEY, AEGIS_MODEL
#   - OpenAI-style gateways: base URL includes /v1
#   - Ollama: http://127.0.0.1:11434/v1 with any non-empty key

python -m aegis run --target https://your-authorized-target.example `
  --goal "Find exploitable vulnerabilities in the public web surface" `
  --report data/assessment.md --json data/assessment.json
```

With your own endpoint, the planner and worker are driven by LLM function calling; the worker
iterates over tools, then emits a structured write-back (facts / findings with evidence_ids /
assets / hints) that is persisted into the dual graph.

### Free local model with Ollama

Ollama exposes an OpenAI-compatible endpoint, so no API credits are needed. On Windows, if
`winget` is not on `PATH`, call it at its full location:

```powershell
& "$env:LOCALAPPDATA\Microsoft\WindowsApps\winget.exe" install --id Ollama.Ollama -e `
  --source winget --scope user --silent --accept-source-agreements --accept-package-agreements

$ollama = "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe"
& $ollama pull qwen2.5:3b
& $ollama create aegis-qwen3b -f models\Modelfile.qwen3b
```

Point `.env` at Ollama:

```ini
OPENAI_BASE_URL=http://127.0.0.1:11434/v1
OPENAI_API_KEY=ollama
AEGIS_MODEL=aegis-qwen3b
```

Then run the fast local profile (root baseline audit + at most two model intents):

```powershell
python -m aegis --config config.ollama.yaml run `
  --target http://127.0.0.1:8099 --scope 127.0.0.1 --allow-private `
  --noise aggressive `
  --goal "Find exposed sensitive files and missing security headers with captured evidence." `
  --report data/ollama-lab-report.md --json data/ollama-lab-report.json
```

Local-model notes:

- `models/Modelfile.qwen3b` sets `num_ctx 16384`. Ollama's default 4096 context silently
  truncates tool results, which makes small models re-run tools and forget evidence.
- A 4 GB GPU runs `qwen2.5:3b` mostly on GPU (~15 s/LLM call); `qwen2.5:7b` spills to CPU and
  is roughly 3× slower.
- Small models often record proved issues as "facts". AEGIS therefore has a deterministic
  evidence-to-finding safety net: failed header checks, sensitive `enum_paths` hits and
  positive probes become evidence-backed findings even if the model omits them.
- `--noise aggressive` is for the loopback lab only. Use `quiet` for any real authorized target.
- The OpenAI path remains supported. To switch back, uncomment the OpenAI lines in `.env`, add
  credits, and remove the Ollama `AEGIS_MODEL` override.

The validated local run is task #14 (status `done`, 11 findings, including exposed `.env`,
`.git/HEAD` and `backup.zip`, each with captured HTTP evidence).

---

## CLI reference

| Command | Purpose |
|---|---|
| `python -m aegis init` | Create `.env` and `config.yaml` from examples |
| `python -m aegis run --target URL_OR_HOST ...` | Start an assessment (repeat `--target`; scope defaults to target hosts) |
| `python -m aegis tasks` | List tasks and status |
| `python -m aegis status ID` | Graph overview for a task |
| `python -m aegis report ID [-o FILE] [--json]` | Markdown report or full JSON export |
| `python -m aegis graph ID` | Mermaid diagram of the exploration graph |
| `python -m aegis dashboard [--allow-launch] [--open] [--port 8787]` | Serve the live web dashboard |
| `python -m aegis tools` | List built-in tools and their parameters |

Useful `run` flags: `--scope` (repeatable in-scope pattern), `--allow-private`, `--mock`,
`--noise off|quiet|balanced|aggressive`, `--interactive` (human approval per tool),
`--no-external`, `--model`, `--task-tokens`, `--intent-tokens`, `--report`, `--json`.

---

## Built-in tools

| Tool | What it does |
|---|---|
| `resolve_dns`, `scan_ports`, `tls_info` | A/AAAA + PTR, async TCP connect scan with banners, TLS cert/expiry inspection |
| `recon_web`, `crtsh_subdomains` | robots/sitemap/links discovery; passive certificate-transparency subdomains |
| `http_fetch`, `check_security_headers`, `tech_fingerprint`, `enum_paths` | Evidence-capturing HTTP; HSTS/CSP/XCTO/XFO/cookie/CORS audit; framework fingerprinting; sensitive-path discovery with soft-404 filtering |
| `probe_sqli`, `probe_xss`, `probe_open_redirect` | Low-volume, detection-only vulnerability probes |
| `run_scanner` | Allowlisted external scanners from PATH (`nmap`, `nuclei`, `httpx`, `ffuf`, `whatweb`, …), with scope-checked host arguments |

All tools are declared with JSON-schema parameters in `aegis/tools/` and exposed to the model
via OpenAI function calling. To add one, decorate a function with `@tool(name=..., description=...,
params=..., required=...)` and import it in `aegis/tools/__init__.py`.

---

## Configuration

`config.yaml` (optional) and environment / `.env` (precedence: CLI flags > env > YAML > defaults):

- **Budgets:** `task_tokens`, `task_turns`, `intent_tokens`, `intent_turns`; reserve-based
  wrap-up (5% or 20k tokens).
- **Engine:** `workers`, `max_planner_rounds`, `max_intents`, `max_tool_calls_per_intent`.
- **Noise:** `profile: quiet` (2 req/s per host, burst/jitter), `balanced` (5), `aggressive`
  (20), `off`.
- **Scope:** `allow_private`, `deny` patterns. Pattern forms: `example.com` (domain +
  subdomains), `*.example.com`, `https://host/path` (URL prefix), `10.0.0.0/8`, exact IP.
  Deny wins; fail-closed on resolution doubt.
- **Approvals:** `mode: auto | rules | interactive`; deny rules are case-insensitive
  substrings or argv-prefix arrays like `["git","push"]`.
- **LLM:** `OPENAI_BASE_URL`, `OPENAI_API_KEY`, `AEGIS_MODEL`, `AEGIS_LLM_TEMPERATURE`,

`AEGIS_USER_AGENT` may be set to identify your scanner traffic.

---

## Tests

```powershell
python -m unittest discover -s tests -v
```

23 tests total: 10 unit tests, 1 end-to-end offline campaign against the local lab,
1 integration test for the real LLM code path (local fake `/chat/completions` server),
and 11 dashboard API tests (snapshot, activity deltas, evidence, graph, launch gate).
The unit tests include the deterministic evidence-to-finding augmentation used by local models.

---

## Project layout

```
aegis/
  aegis/
    cli.py        __main__.py    config.py     db.py       scope.py
    guard.py      llm.py         planner.py    worker.py   engine.py
    mock.py       report.py      dashboard.py  prompts/    tools/
    web/                         # dashboard UI (index.html, app.js, styles.css)
  examples/vulnerable_app.py     # safe local test lab
  models/Modelfile.qwen3b        # 16k-context Ollama model for local runs
  tests/                         # unit + integration + dashboard tests
  config.example.yaml  config.ollama.yaml  .env.example  requirements.txt
data/                            # SQLite DB, task workspaces, reports (gitignored)
```

## Roadmap

Concurrent workers, MITM/browser traffic capture, finding retest loop, MCP/skills
integration, SARIF/CVE enrichment, PostgreSQL backend, multi-user dashboard auth.

## License / attribution

AEGIS is original code. ARTEX is AGPL-3.0 © its contributors; this project borrows its
*ideas* only. Use both responsibly and only on authorized targets.
