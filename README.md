# WeightGuard

WeightGuard is a security assessment tool for open-weight model artifacts. It inventories submitted files, inspects supported formats without executing model code, redacts sensitive evidence, and reports exactly which checks ran. A report is not a certification that a model is safe.

**Release status:** the Render API and frontend are live. After commit `ed957343f4a9b43b2a715bf5507dc54595ba90cb`, the API health and capabilities endpoints and the frontend plus production asset returned HTTP 200. Local authenticated upload-to-report smoke verification is available through `scripts/smoke_test.py`. Real-model behavioral inference is `NOT_RUN`. LLM planning uses `RULES_BASED` unless a real provider call succeeds.

## Problem and technical approach

Model repositories mix large weight shards with configuration, archive, and custom code files. Loading an untrusted model to inspect it can execute attacker-controlled behavior. WeightGuard instead performs bounded static inspection, lets a typed agent select applicable scanners from the actual inventory, and preserves explicit coverage and verification labels.

The workflow records inventory, planning mode, scanner selection, tool execution, finding correlation, at most one bounded follow-up, and final coverage. A strict Pydantic plan validator limits provider output to known scanner IDs. Unavailable providers, invalid output, and timeouts use the deterministic rules planner.

## Architecture

```mermaid
flowchart LR
  Browser[React + Vite] -->|HttpOnly session + CSRF / optional API key| API[FastAPI]
  API --> Intake[Upload or pinned Hugging Face intake]
  Intake --> Inventory[SHA-256 inventory]
  Inventory --> Agent[Typed LangGraph planner / rules fallback]
  Agent --> Scanners[Allow-listed static scanner tools]
  Scanners --> Correlation[One bounded follow-up and correlation]
  Correlation --> Report[Versioned JSON report and execution events]
  Report --> Disk[(Persistent report storage)]
  Agent -. real inference not configured .-> Behavior[Isolated model runner]
```

## Scanner methodology and supported formats

- `.safetensors`: header, tensor metadata, and offset validation; tensor contents are not loaded.
- `.pkl`, `.pickle`, `.pt`, `.pth`, `.bin`: pickle opcode inspection only; no `pickle.load` or unrestricted `torch.load`.
- `.json`, `.yaml`, `.yml`: parse and configuration checks plus redacting privacy recognizers.
- `.py`: static code indicators and privacy checks; source is not executed.
- `.zip`, `.whl`: archive metadata, path traversal, and symlink checks; archives are not extracted.
- `.md`, `.txt`: privacy pattern checks.
- Other formats are reported as unsupported rather than treated as clean.

Hugging Face intake pins the repository revision, downloads only explicitly selected supported files, keeps the aggregate full-download cap at 50 MiB, hashes fully downloaded files, validates redirects, and reports skipped files with reasons. A selected SafeTensors file over that cap is eligible for `REMOTE_HEADER_ONLY`: the scanner requests the 8-byte prefix and then only the declared JSON header with HTTP Range requests, up to 16 MiB by default. It validates names, types, shapes, offsets, bounds, and overlap. It does not download or inspect tensor payloads and reports `FULL_FILE_HASH_NOT_COMPUTED`. A server that ignores Range is `UNSUPPORTED`; the scan is not represented as a successful payload scan. Presidio is optional; built-in redacting recognizers work without it.

The SnapRef Moss v4 demonstration completed against the public Hugging Face repository: `snapref_moss_v4_fp8.safetensors` at commit `05ca53f158e86d431da232d251ebda0e8f11b16b` is 740,043,664 bytes. The remote header scanner received 269,392 bytes, validated the header, and inventoried 2,693 tensors (`F32`, `F8_E4M3`). It reports `REMOTE_HEADER_ONLY / COMPLETE`, `FULL_FILE_HASH_NOT_COMPUTED`, payload `NOT_DOWNLOADED`, real-model behavior `NOT_RUN`, and planner mode `RULES_BASED`. See [the generated report](docs/demo/reports/snapref-moss-v4-remote-header.json). This evidence covers the header only and is not a model safety claim.

Behavioral analysis of the uploaded model remains `NOT_RUN`. The separate synthetic fixture tests a deterministic test double using repeated baseline, trigger, and control prompts. Its measurements demonstrate that fixture path only and say nothing about the uploaded model or arbitrary trained-model backdoors.

## Install and run locally

Python 3.11+ and Node 20+ are required. In PowerShell:

```powershell
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-agent.txt
$env:WG_CORS_ORIGINS = 'http://localhost:5173'
$env:WG_WEB_USERS = '{}' # Set real scrypt hashes for browser login; see Configuration.
$env:WG_SESSION_SECRET = 'replace-with-a-long-random-local-secret'
uvicorn app.main:app --reload --port 8000
```

In another PowerShell terminal:

```powershell
cd frontend
npm ci
$env:VITE_API_BASE_URL = 'http://localhost:8000'
npm run dev
```

Create a browser user hash with `python scripts/hash_password.py`; store the username and returned hash in the server-only `WG_WEB_USERS` JSON map. Never put passwords or server credentials in Vite variables. Local development without configured auth uses the local-development owner; set `WG_ENV=production` to reject requests when auth is absent.

## Configuration

| Variable | Purpose |
|---|---|
| `WG_ENV` | Set `production` to fail closed when neither session users nor API keys are configured. |
| `WG_WEB_USERS` | Server-side JSON username to scrypt-hash map; create a hash with `scripts/hash_password.py`. |
| `WG_SESSION_SECRET` | Private HMAC key for signed browser sessions and CSRF tokens. |
| `WG_COOKIE_SECURE` | `true` for HTTPS deployment. |
| `WG_COOKIE_SAMESITE` | `none` for separate HTTPS Render origins; use `lax` for local HTTP. |
| `WG_SESSION_TTL_SECONDS` | Browser session lifetime (default 43200). |
| `WG_API_KEYS` | Optional comma-separated programmatic API keys; reports are isolated by key fingerprint. |
| `WG_CORS_ORIGINS` | Exact comma-separated browser origins. |
| `WG_DATA_DIR` | Report and temporary intake storage path. Use persistent mounted storage in deployment. |
| `WG_MAX_UPLOAD_BYTES` | Combined upload cap (default 100 MiB). |
| `WG_HF_MAX_DOWNLOAD_BYTES` | Aggregate full-download cap (default 50 MiB); larger selected SafeTensors files use bounded header-only ranges when supported. |
| `WG_LLM_PROVIDER` | `openai`, `ollama`, or empty for rules-based planning. |
| `WG_OPENAI_BASE_URL`, `WG_OPENAI_MODEL`, `OPENAI_API_KEY` | OpenAI-compatible URL, model, and server-side credential. |
| `WG_LLM_TIMEOUT_SECONDS` | Provider request timeout, clamped to 1–30 seconds (default 12). |
| `WG_OLLAMA_URL`, `WG_OLLAMA_MODEL` | Ollama endpoint and model; the deployed service must be able to reach it. |
| `VITE_API_BASE_URL` | Public API origin compiled into the frontend. This is an address, never a credential. |

No real LLM provider is configured in this checkout. Provider status and execution mode are reported rather than simulated.

## API

- `GET /api/v1/health`, `GET /api/v1/capabilities`
- `POST /api/v1/auth/login`, `GET /api/v1/auth/session`, `POST /api/v1/auth/logout`
- `GET /api/v1/providers/health`
- `POST /api/v1/scans/upload` (multipart `files`)
- `POST /api/v1/scans/huggingface` (repository and optional explicit `download_files`)
- `GET /api/v1/scans`, `GET /api/v1/scans/{scan_id}`
- `GET /api/v1/scans/{scan_id}/report`, `GET /api/v1/scans/{scan_id}/report/download`
- `POST /api/v1/scans/{scan_id}/behavioral/synthetic`

Browser login uses a rotated HttpOnly signed cookie, server-side configured users, Origin and CSRF checks on writes, and CORS credentials restricted to configured origins. Logout clears the browser cookie; signed sessions are stateless and a copied cookie remains valid until expiry. Programmatic clients may use `X-API-Key`. In production, set both session configuration and any desired API keys. Rate limits are process-local; use a shared gateway/limiter for multi-instance deployments.

## Verification

```powershell
cd backend
python -m pytest -q
python -m compileall -q app tests
cd ..\frontend
npm ci
npm run build
cd ..
python scripts/smoke_test.py --frontend
```

The smoke script launches an isolated local API and Vite when needed, signs in two temporary users, uploads a controlled configuration, polls and checks the report, verifies cross-user denial, and runs the synthetic fixture. To test a running service, set `WG_SMOKE_USERNAME`, `WG_SMOKE_PASSWORD`, `WG_SMOKE_OTHER_USERNAME`, and `WG_SMOKE_OTHER_PASSWORD`, then use `--connect --base-url <origin>`. See [Render deployment](docs/DEPLOY_RENDER.md) for the public version.

## Docker

`docker compose up --build` builds the multi-stage frontend and non-root backend image. The container has a health check, dropped capabilities, read-only root filesystem, resource limits, and a persistent data volume. Compose configuration has validated. The Docker daemon was unavailable during release verification, so image build and container startup remain unverified.

## Screenshots and demo

A current production frontend build passed, but no screenshot asset has been captured for this release. The three-minute walkthrough is [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md); no demo video URL is available yet.

## Deployment and submission links

A native two-service Render Blueprint is in [render.yaml](render.yaml). No service has been provisioned, so these URLs are intentionally unclaimed:

- Public GitHub URL: **not supplied or verified**.
- Public deployment URL: **not provisioned or verified**.
- Demo video URL: **not recorded or supplied**.

See [docs/SUBMISSION_CHECKLIST.md](docs/SUBMISSION_CHECKLIST.md) before submission. The demo walkthrough is [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md).

## Security limitations

Static checks are heuristic and incomplete. The application does not run arbitrary model inference, universally detect backdoors, scan with ClamAV, establish model training provenance, or certify safety. Temporary uploads are cleaned after scanning; persistent reports require protected storage and backups. On public hosting, validate the assigned origins, enable HTTPS cookies, maintain private user hashes and secrets, and run the deployed smoke test before publishing a URL.
