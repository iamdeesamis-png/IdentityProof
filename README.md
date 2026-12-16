# IdentityProof — RT-COMMS/1 Repo 5

IdentityProof is an isolated Python 3 standard-library identity and authorization model for Round Table seats and device identities.

## Quick start

    python3 -m unittest -v
    python3 -m identityproof --store ./local-state init
    python3 -m identityproof --store ./local-state status
    python3 -m identityproof --store ./local-state seats
    python3 -m identityproof --store ./local-state challenge --identity muse:penguin-seat --enrollment
    python3 -m identityproof --store ./local-state verify-chain
    python3 -m identityproof --store ./local-state evidence --out evidence.json

CLI intentionally does not accept private keys or signatures on command lines. Enrollment/authentication proofs are supplied through the library API by a future protected key provider. The challenge command only issues a one-use nonce.

## Identity and enrollment

The registry models seat/device identities, allowed roles, key IDs, SHA-256 key fingerprints, expiry and revocation. Enrollment requires a one-use, expiring challenge and a proof bound to seat, device, role, key ID, key fingerprint, challenge nonce and expiry. The nonce is consumed after successful enrollment. Authentication uses a fresh one-use challenge-response bound to identity, key ID, session ID and STOP generation.

## Cryptographic limitation

Python standard library does not provide Ed25519 signing or verification. This project therefore uses HMAC-SHA256 only as a deterministic test-fixture mechanism. It is explicitly NOT PRODUCTION AUTHENTICATION. No production key generation, storage, import, persistence or enrollment is included. Test keys are in-memory fixture constants and are never stored in the registry. Production use requires an audited asymmetric implementation, protected private-key storage, certificate/enrollment authority, signed identity records and independent identity verification.

## Rotation, expiry and revocation

Credential records contain key ID, fingerprint, expiry and revoked state; raw key bytes are never persisted. Rotation marks the old key revoked and records the new fingerprint/expiry. David or Muse can revoke a key or identity in the model. Expired and revoked keys are rejected. Rotating/revoking a key invalidates use of prior attestations because every attestation is rechecked against the active registry key.

## Capability attestations and governance

Capabilities are limited by the seat registered roles. Attestations bind identity, key ID, sorted capability set, session ID, STOP generation and expiry. Muse alone may checkpoint a proposal digest; David alone may approve it. Approval is valid only for the exact digest and current STOP generation. David or Muse can invoke STOP; STOP increments generation, clears governance and pending challenges, and blocks new challenge/authentication/attestation. Only David can resume with a new session ID.

## Audit and evidence

The audit JSONL file is append-only in the application model and SHA-256 hash-chained with sequence and previous-hash binding. Startup/status verifies the chain. Evidence bundles redact nonce/proof/secret-like fields and hash the resulting canonical JSON. Hash chains detect edits/reordering but do not authenticate the writer or prevent a privileged filesystem attacker from rewriting the entire chain.

## Security boundaries and limits

- Local registry is a prototype; it is not a secure hardware-backed identity provider.
- Role strings are policy labels in this offline model, not cryptographically authenticated humans.
- HMAC fixture signatures are forgeable by anyone holding the fixture key and must never be deployed.
- No Ed25519 implementation, real keys, certificate authority, device attestation, secure storage, network transport, phone/ADB operation, installation, permission grant, spending, signup or external account access.
- File locking and atomic JSON replacement support local serialized writes, but production concurrency, crash recovery, backup/restore and anti-rollback need a dedicated transactional store and signed checkpoints.
- STOP is local to this store; distributed STOP propagation requires authenticated transport and monotonic remote generation enforcement.
