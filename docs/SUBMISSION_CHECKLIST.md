# WeightGuard release and submission checklist

## Public links

- [x] Public GitHub repository: https://github.com/akshattiwary51-akt/WeightGuard
- [x] Render frontend: https://weightguard-web.onrender.com
- [x] Render API health: https://weightguard-api.onrender.com/api/v1/health
- [x] Render API capabilities: https://weightguard-api.onrender.com/api/v1/capabilities
- [ ] Three-minute demo video URL: record and add before Unstop submission.

## Verified implementation

- [x] Latest functional application commit `ed957343f4a9b43b2a715bf5507dc54595ba90cb` is deployed to both Render services.
- [x] Later documentation commit `5f99a07e2660b5262aee076973f0a0adb4f9b6a0` is on GitHub `main`.
- [x] Phase 9 backend test suite: 47 tests passed.
- [x] Python compilation passed.
- [x] TypeScript checking passed.
- [x] Vite production build passed directly.
- [x] Local authenticated end-to-end smoke test passed.
- [x] Public frontend and API health/capabilities returned HTTP 200.
- [x] Public SnapRef Moss v4 remote SafeTensors header inspection completed.
- [x] Public report showed local / selected-remote / inspected-remote / skipped counts as 0 / 1 / 1 / 1.

## SnapRef Moss v4 evidence

- Repository: `0ppxnhximxr/SnapRef-Moss-v4`
- Pinned revision: `05ca53f158e86d431da232d251ebda0e8f11b16b`
- Remote file size: 740,043,664 bytes.
- Range response bytes: 269,392.
- Tensor records: 2,693.
- Tensor types: F32 and F8_E4M3.
- Header status: VALID.
- Full-file hash: `FULL_FILE_HASH_NOT_COMPUTED`.
- Tensor payload: `NOT_DOWNLOADED`.
- Real-model behavioral analysis: `NOT_RUN`.
- The skipped-file count refers to a full download skipped because of the 50 MiB cap; the separate remote header inspection completed.
- This is structural header inspection, not a complete model safety verdict.

Report: `docs/demo/reports/snapref-moss-v4-remote-header.json`.

## Remaining limitations / verification

- [ ] Docker image build and container runtime: unverified because the Docker Desktop Linux engine was unavailable.
- [ ] Live LLM-assisted planning: not verified; rules-based mode was used in the demonstrated scan.
- [ ] Real-model behavioral/backdoor inference: not implemented; behavioral status remains `NOT_RUN`.
- [ ] ClamAV and PDF reporting: unavailable/not implemented.
- [ ] Persistent storage: the free Render backend uses ephemeral local storage; do not rely on it for durable scan history or uploaded model files.
- [ ] Record the final three-minute demo and verify its public link.

## Before sharing with judges

- [ ] Rotate any demo password that was previously shared in chat.
- [ ] Rotate the production session secret if it was exposed or reused outside Render.
- [ ] Confirm the public demo account is limited to non-sensitive demonstration use.
- [ ] Test the app from a signed-out/incognito browser and confirm the current login flow.
- [ ] Re-run the SnapRef scan shortly before recording if time and free-tier availability permit.

