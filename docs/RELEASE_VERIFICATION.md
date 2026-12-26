# Release verification — 2026-12-26

## Frontend dependency recovery

The repository dependency graph and `package.json` versions were synchronized; the lockfile is v3 and no package versions were upgraded. This machine runs Node 24.11.1 and npm 11.4.2, while npm's configured registry was `https://registry.npmmirror.com`. The lockfile also contained 115 resolved tarball URLs for that mirror. Offline install then failed because those tarballs were not cached, and an install attempt produced npm's `Exit handler never called` error. The lockfile URLs were normalized to `https://registry.npmjs.org`, and clean installation succeeded when npm was explicitly pointed at the official registry with retries/time bounded. `npm ls --depth=0` then showed all direct dependencies valid, and the build passed. No dependencies were added or upgraded.

## Executed checks

| Check | Result | Evidence / limit |
|---|---|---|
| Backend pytest suite | PASS — 34 passed | Includes scanner, agent, behavioral fixture, HF ingestion/API, session rotation, CSRF/Origin, expiry, logout, ownership, and rate-limit cases. |
| Python compilation | PASS | `python -m compileall -q app tests`; smoke/hash scripts also pass `py_compile`. |
| Node/npm environment | PASS | Node v24.11.1, npm 11.4.2, lockfile version 3. |
| Clean frontend install | PASS — 115 packages | `npm ci --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000 --no-audit --no-fund`. The configured mirror was `registry.npmmirror.com`; the lockfile now resolves tarballs from the standard npm registry. |
| Dependency integrity | PASS | `npm ls --depth=0` shows all eight declared direct dependencies installed. |
| TypeScript and production build | PASS | `npm run build` completed `tsc -b` and Vite production build; 1,581 modules transformed. |
| Local backend + Vite smoke | PASS | `python scripts/smoke_test.py --frontend` started local Uvicorn and Vite and passed health, capabilities, session login, upload, scan polling, report schema/coverage, history, JSON download, cross-user denial, synthetic fixture, and logout. Execution mode was `RULES_BASED`; real-model behavior stayed `NOT_RUN`. |
| Hugging Face intake | PASS — controlled test | API path and pinned repository ingestion are covered with a mocked HF transport in tests. A previous actual public tiny-random model report remains in `docs/demo/reports/`; this release smoke did not repeat a live HF download. |
| Docker Compose config | PASS | `docker compose config` parsed the local container configuration. |
| Docker engine/image/runtime | UNVERIFIED | `docker info` could not connect to `//./pipe/dockerDesktopLinuxEngine`; no image build or container startup was attempted. |
| Render Blueprint | PARTIAL | YAML parse passed; Python 3.11.9 and Node 24.11.1 are pinned from the locally verified runtimes. No Render CLI/API schema validation or deployment was performed. |
| Live LLM planning | NOT RUN | No actual provider credential or endpoint is configured. Rules-based mode is retained and accurately reported. |
| Real-model behavioral inference | NOT RUN | No isolated runner is configured; only the synthetic test-double endpoint was exercised. |
| Public deployment | NOT RUN | No service was provisioned and no public URL was tested. |
| Visual browser walkthrough | NOT RUN | HTTP smoke confirms Vite serves the React entry and auth/report modules, and API/session paths pass; no browser-driven screenshot or interaction recording was made. |

## Commands

```powershell
cd backend
python -m pytest -q
python -m compileall -q app tests
cd ..
cd frontend
npm ci --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000 --no-audit --no-fund
npm ls --depth=0
npm run build
cd ..
python scripts/smoke_test.py --frontend
docker compose config
```

Run Docker build/start checks only after `docker info` returns a server. Run the public smoke script only after actual service origins and test users are configured.
