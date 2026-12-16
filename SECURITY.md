# ReadinessProof security boundary

- Python standard library only; no network, sockets, subprocess, dynamic execution or third-party packages.
- Upstream 23 repositories are read-only; manifests and recorded TESTS.txt are verified but upstream tests are not rerun or modified.
- Only ~/work/ReadinessProof/ is written.
- No production keys, credentials, owner identities, approvals or real signatures are present.
- Public deterministic HMAC material is synthetic test data only; never accepted as production-authenticated evidence.
- Owner receipt must bind fresh challenge, nonce, exact AcceptanceProof report digest, role, decision and expiry. Challenge and receipt digests/signatures are verified in synthetic test mode only.
- No submitter self-verification; no submitter/verifier self-closure; dependency order enforced.
- Live evidence absent or unverified remains MISSING/OPEN. No fixture can elevate live readiness.
- Readiness L4 is a decision record only; execution and release flags remain false.
- Redacted SHA-256 hash-chained audit is tamper-evident, not immutable against privileged rewrite.
- No owner approval is fabricated, inferred or simulated as live.
