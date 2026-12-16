# Security model and limitations

IdentityProof is a local prototype and test harness, not a production authentication system.

## Controls modeled
- Seat/device identity registry and role allowlists.
- One-use enrollment challenge with proof binding seat, device, role, key ID, fingerprint, nonce and expiry.
- Challenge-response authentication bound to session and STOP generation.
- Key fingerprint, expiry, rotation and revocation checks; old key revoked during rotation.
- Capability attestations bound to identity, key ID, capability set, session, STOP generation and expiry.
- Muse-only checkpoint, David-only consequential approval, David/Muse STOP, David-only resume.
- STOP increments generation, invalidates attestations/governance and clears outstanding challenges.
- SHA-256 hash-chained audit with sequence and previous-hash validation.
- Redacted, integrity-checked evidence bundle.

## Cryptography
Ed25519 is not available in Python standard library. HMAC-SHA256 is used only in test fixtures and is marked NOT PRODUCTION. No real secret key is stored or accepted by the CLI. SHA-256 fingerprints are not signatures. A production build must use an audited asymmetric cryptographic provider and protected key custody.

## Threats and residual risks
- Impersonation is blocked in tests by proof/key fingerprint mismatch, but fixture HMAC does not establish real identity.
- Replay is blocked by one-use nonce state; production must persist it transactionally across replicas and restarts.
- Revocation/rotation/expiry are enforced locally; no external revocation distribution exists.
- Hash chain detects local tampering/reordering but cannot prevent full rewrite by a privileged filesystem attacker.
- The registry actor labels (David/Muse) are policy assertions, not proof of the actual human.
- Local STOP does not propagate across disconnected systems.
- No network, phone, ADB, install, permission, account, spend, signup or publishing functionality exists.
