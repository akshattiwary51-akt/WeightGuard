# WeightGuard — public three-minute demo

**Live frontend:** https://weightguard-web.onrender.com  
**API health:** https://weightguard-api.onrender.com/api/v1/health  
**Source:** https://github.com/akshattiwary51-akt/WeightGuard

Use the public application after confirming the demo account password and production session secret have been rotated. Do not record credentials in the video. Keep the scan in `RULES_BASED` mode unless a real provider call has been configured and verified. Total runtime: 3:00.

## Run of show

**0:00–0:20 — Problem and product**  
“Open-weight models are easy to obtain, but their files and metadata still need security inspection before deployment. WeightGuard is an AI-agent-assisted model security assessment tool. It records what it inspected, what it found, and what it could not verify.”

**0:20–0:45 — Start the public assessment**  
Open the WeightGuard frontend, sign in using a rotated demo account, and enter:
- Repository: `0ppxnhximxr/SnapRef-Moss-v4`
- Weight path: `snapref_moss_v4_fp8.safetensors`

Start the scan. Avoid showing the password or any secret configuration.

**0:45–1:20 — Agent orchestration**  
Show the agent activity panel. Explain that the current run uses `RULES_BASED` planning because no live LLM provider is configured. Point out the inventory-bound selection of `remote_safetensors_header`, the HTTP Range tool invocation, and the terminal completion event.

**1:20–2:05 — Key technical result**  
Show the public report:
- Remote file size: 740,043,664 bytes.
- Range response bytes inspected: 269,392.
- SafeTensors header: `VALID`.
- Tensor records: 2,693.
- Tensor types: `F32` and `F8_E4M3`.
- Remote file revision: `05ca53f158e86d431da232d251ebda0e8f11b16b`.

Explain that the range requests retrieved the header and tensor index, not the tensor payload. The payload was not downloaded or inspected.

**2:05–2:35 — Honest security coverage**  
Point out:
- Full-file hash: `FULL_FILE_HASH_NOT_COMPUTED`.
- Full download: skipped because the configured cap is 50 MiB.
- Real-model behavioral analysis: `NOT_RUN`.
- Malware scanner: unavailable where ClamAV is not configured.

Emphasize that a valid header is a structural validation result, not proof that the complete model is safe or free of backdoors.

**2:35–3:00 — Report and impact**  
Show the tensor inventory, download-reduction figure, coverage labels, and JSON report download. Close with: “WeightGuard makes large-model structural inspection more resource-efficient while keeping evidence and coverage limitations explicit.”

## Core proof point

The public SnapRef Moss v4 demonstration inspected 269,392 response bytes for a 740,043,664-byte remote file — about 0.0364% of the file size — without downloading the tensor payload. This is remote SafeTensors header inspection, not a full-file scan or a model safety verdict.

## Backup evidence

The committed report is `docs/demo/reports/snapref-moss-v4-remote-header.json`. If the free Render service is sleeping or the live scan is slow, show this report from the public GitHub repository as backup evidence and clearly label it as the saved result of the earlier live scan.

## Optional second examples

Only use these if the live scan completes early:
- Synthetic suspicious pickle fixture: demonstrates static opcode inspection without deserialization.
- Synthetic privacy fixture: demonstrates sensitive-data detection and redaction.
- Synthetic trigger fixture: demonstrates the test harness only; it does not demonstrate backdoor detection in the submitted real model.

## Recording checklist

- Record at 1080p if available; keep browser zoom readable.
- Do not show passwords, session cookies, API keys, or Render environment variables.
- Pre-open the application and sign in before recording, without showing credentials.
- Keep the full video at or below three minutes.
- Verify the final video link is publicly viewable before submitting it.
