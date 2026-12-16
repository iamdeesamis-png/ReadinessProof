# ReadinessProof — Round Table Repo23

Offline Python-standard-library production-readiness gap registry, owner-evidence intake contract, fail-closed closure state machine, readiness-level evaluator and offline bundle. Reads upstream evidence and the Repo22 AcceptanceProof report; writes only under ~/work/ReadinessProof/.

## Commands

    python3 -m readinessproof evaluate-live
    python3 -m readinessproof intake-status
    python3 -m readinessproof issue-challenge --role muse_checkpoint
    python3 -m readinessproof issue-challenge --role david_approval
    python3 -m readinessproof simulate-ready
    python3 -m readinessproof verify-audit
    python3 -m readinessproof verify-bundle

issue-challenge creates a local synthetic test challenge, not a real owner request or signed challenge. The verifier has no production identity keys, trust anchors or cryptographic service. It does not assert that a real Muse or David receipt exists. Current live intake correctly reports MISSING.

## The 11 registered blockers

1. AuthorityProof mandatory quorum (0/3)
2. Muse checkpoint
3. David approval
4. Production identity
5. Production trust anchors and authenticated time
6. Independent production witnesses
7. Authenticated build attestation
8. Production transparency checkpoint
9. Artifact-to-release-signer binding
10. Production dependency policy
11. Explicit execution authorization

Each registry item defines a proposed responsible role (unassigned unless explicitly stated), independent approval requirements, exact closure criteria, required evidence fields, evidence schema and dependency list. dependency_order() rejects cycles and orders dependencies before dependents.

## Owner authority intake

The receipt contract requires role, unique principal, current challenge ID/hash/nonce, exact AcceptanceProof report SHA-256, explicit APPROVE decision, issue/expiry, signature and schema version. Muse, David and execution authorization are separate mandatory roles; principal reuse is rejected by the intended AuthorityProof policy. A challenge is digest-bound and expiring.

Only public deterministic HMAC test fixtures are supported in this local build. They are marked synthetic and are never production-authenticated. Live intake is not populated by fixtures. Real receipts require an independently authenticated production identity and trust-verification implementation; without those dependencies, they remain NOT VERIFIED and cannot close a gap. No owner approval is fabricated or inferred.

## Closure workflow

    OPEN -> EVIDENCE_SUBMITTED -> VERIFIED -> CLOSED

Each transition is ordered and evidence-bound. Submitter cannot verify; submitter or verifier cannot close. A verifier must be distinct and dependencies must already be CLOSED. Evidence must match the current AcceptanceProof report digest, required schema/fields, freshness and expiry. A tampered, stale, replayed, forged or out-of-order item fails closed.

## Readiness levels

- L0_BLOCKED: 0/11 gaps CLOSED; current live result.
- L1_FOUNDATION: trust anchors + production identity CLOSED.
- L2_OWNER_AUTHORITY: L1 plus Muse checkpoint + David approval + AuthorityProof 3/3 CLOSED.
- L3_TECHNICAL_ASSURANCE: L2 plus independent witnesses, authenticated attestation, transparency checkpoint, signer binding and dependency policy CLOSED.
- L4_READY_DECISION_ONLY: all 11 gaps CLOSED, including explicit execution authorization; this is still a decision record only.
- L4_READY_DECISION_ONLY: 11/11 independently verified and closed; a readiness decision only, never execution or release permission.

simulate-ready exercises all 11 synthetic closures in dependency order. Its READY_DECISION_ONLY result is an isolated test fixture and does not update live intake or the live readiness level.

## Limits

This is a local readiness evidence manager, not a production trust service. Local SHA-256 and test HMAC are not production signatures. No real key, credential, owner approval, external verification, network, phone, spend, signup, installation, execution, release, commit, push, publish or GitHub operation occurs.
