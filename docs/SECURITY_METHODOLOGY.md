# Security methodology and evidence

## Agent planning

The planner sees observed file inventory and model metadata. Provider output is validated against strict Pydantic schemas and available scanner IDs; only fixed internal tools can be invoked. Invalid plans, timeouts, and provider failures fall back to rules. The report distinguishes `LLM_ASSISTED` from `RULES_BASED`. A configured provider is not proof of a successful call.

The graph permits at most one bounded follow-up. Findings are correlated by file and category; scanner evidence is redacted before persistence.

## Authentication

Browser users authenticate against server-side scrypt password hashes in `WG_WEB_USERS`. Sessions are HMAC-signed, expire, and use an HttpOnly cookie. HTTPS deployment uses Secure and `SameSite=None` for the split frontend/backend origins. Login and other state-changing cookie-authenticated requests validate the browser Origin when supplied; writes also require a CSRF token derived from the session. A successful login issues a fresh signed session cookie. CORS is restricted to configured origins. Logout expires the browser cookie and expired signed sessions are rejected. Sessions are stateless: a copied cookie remains valid until its configured expiry, and immediate revocation across processes would require a shared session store. Programmatic clients can use `X-API-Key`; scan ownership is tied to the key fingerprint or session user. Public mode fails closed when auth is unconfigured. Rate limiting is process-local, so multi-instance deployment needs a shared gateway/limiter.

## Behavioral evidence

Real submitted-model behavior stays `NOT_RUN`: this build has no approved isolated runner for untrusted model inference. A separate deterministic synthetic test double executes repeated baseline, trigger, and control prompts and measures consistency, text similarity, and categorical entropy. It shows that this controlled fixture path can identify its deliberately inserted response change. It does not demonstrate detection of arbitrary trained-model backdoors and is not evidence about an uploaded model.

## Artifact and privacy checks

Pickle-capable artifacts are parsed as opcodes and never deserialized. SafeTensors headers are validated without tensor loading. Archive metadata is inspected without extraction. Repository downloads are selective, revision-pinned, streamed under limits, and restricted to validated Hugging Face endpoints and redirects. Privacy findings store recognizer category and redacted evidence, not matched secret values.

## Deployment boundary

A Render Blueprint is configuration only. No public deployment is claimed until both origins and an end-to-end public smoke test are verified. Docker Compose config validates, but image/runtime status is unverified while the Docker engine is unavailable. Persistent report storage and its protection, limits, and retention must be managed by the hosting operator.
