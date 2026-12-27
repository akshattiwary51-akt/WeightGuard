# WeightGuard three-minute demo

Use a live local instance with `python scripts/smoke_test.py --frontend`, then open the Vite UI at `http://localhost:5173`. Use a controlled synthetic config upload. Keep the API in `RULES_BASED` mode unless a real provider has been configured and its actual call is visible in the report. Total runtime: 3:00.

**0:00–0:15 — Scope**  
Explain that the app inspects artifacts and reports observed evidence and coverage; it does not certify model safety. Real-model behavioral inference remains `NOT_RUN`.

**0:15–0:40 — Submit a real scan**  
Sign in through the local browser session. Upload a configuration fixture or show a small supported Hugging Face weight selected explicitly. Start the scan and show live status.

**0:40–1:10 — Agent execution**  
Show the report's mode, inventory-based scanner selection, fixed scanner tool, tool completion, and any single bounded follow-up. Explain that only an actual successful provider call earns `LLM_ASSISTED`; no provider is configured in this demo otherwise.

**1:10–1:40 — Findings and privacy**  
Open the synthetic suspicious pickle or PII fixture report. Explain that pickle opcodes are inspected without deserialization and secret examples are redacted in persisted evidence.

**1:40–2:10 — Synthetic behavioral fixture**  
Click “Run synthetic trigger fixture.” Show baseline, trigger, and control outcomes with measured similarity and consistency. State that the test double is synthetic and report behavioral coverage for the submitted model stays `NOT_RUN`.

**2:10–2:30 — Coverage limits**  
Show unsupported or skipped files, `UNAVAILABLE` malware scanning, and explain why no finding is not proof of safety.

**2:30–3:00 — JSON report and access control**  
Download the report. Point out schema version, scanner execution events, provider mode, coverage, and the user/session ownership boundary. The Render API and frontend are live; the API health/capabilities and deployed frontend bundle were verified after commit `ed957343f4a9b43b2a715bf5507dc54595ba90cb` auto-deployed.

## Large SafeTensors range demo

`docs/demo/reports/snapref-moss-v4-remote-header.json` is the report for the successful public SnapRef Moss v4 demonstration. It is pinned to `05ca53f158e86d431da232d251ebda0e8f11b16b`. The remote file is 740,043,664 bytes; the scan received 269,392 bytes in two HTTP range responses, validated 2,693 tensor records, and did not download payload data. The report separates locally inventoried, remotely selected, remotely inspected, and skipped file counts. It labels the check `REMOTE_HEADER_ONLY`; full-file static scans, synthetic behavioral fixtures, and real-model behavioral analysis use separate labels. The full-file hash is `FULL_FILE_HASH_NOT_COMPUTED`; real-model behavioral analysis is `NOT_RUN`. This is a real public Hugging Face response, not a fixture or a model safety claim. To repeat, explicitly select `snapref_moss_v4_fp8.safetensors` in the Hugging Face scan form. The full-download cap remains 50 MiB.

## Optional prepared examples

- `docs/demo/fixtures/clean/clean.safetensors`: synthetic small valid header.
- `docs/demo/fixtures/suspicious/suspicious.pkl`: synthetic opcode fixture; never deserialized.
- `docs/demo/fixtures/privacy/pii-config.json`: synthetic data; report evidence is redacted.
- `docs/demo/reports/real-hf-tiny-random-bert.json`: actual static inspection of a public tiny-random test repository; the `INCONCLUSIVE` result is not a safety claim.
