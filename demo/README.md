# Attack demo

Two ways to watch the defences work.

## 1. Scripted attacks: `scs demo`

```bash
scs demo                    # or: python demo/attack_demo.py
```

The cast is the **CA** (offline Root, online Intermediate), **Alice** (publisher),
**Bob** (approver), **Mallory** (attacker who controls a mirror and is also a junior
approver), and the **updater** on a user's device. Every attack must be stopped by
the check listed here, or the demo exits with an error.

| # | Scenario | What Mallory does | Stopped by |
|---|----------|-------------------|------------|
| 0 | Normal release | (nothing) Alice signs, Bob cosigns | installs |
| 1 | Tampered file | swaps the download for malware | 4. SHA-256 |
| 2 | Tampered manifest | edits the manifest's hash to match her malware | 3. signatures |
| 2b | Tampered signature | flips a bit in Bob's signature | 3. signatures |
| 3 | Untrusted CA | builds her own CA with identical names | 1. chain of trust |
| 4 | Impersonation | attaches Alice's and Bob's real certs, signs with her key | 3. signatures |
| 4b | Insider self-approval | uses her approver cert as the publisher too | 1. chain (role) |
| 5 | Revoked certificate | steals Alice's key after it was revoked | 2. revocation |
| 6 | Recovery | (nothing) Alice rotates to a new key | installs |
| 6b | Downgrade | serves an older, genuinely signed build | 5. version |
| 6c | Replay | replays a release whose manifest expired | 6. freshness |
| 7 | Stolen approver key | signs with Bob's stolen, revoked key | 2. revocation |
| 7b | MITM: hidden CRL | mirror leaves the CRLs out | 2. revocation (fails closed) |
| 7c | MITM: old CRL | mirror serves a CRL from before the revocation | 2. revocation (rollback) |

## 2. Real CLI and server: `demo/cli_walkthrough.sh`

```bash
bash demo/cli_walkthrough.sh
```

Sets up the CA with `scs ca ...`, signs and cosigns with `scs sign` / `scs cosign`,
starts `scs server run`, uploads through the publish gate, installs with
`scs update`, then shows the gate refusing an unapproved release and the updater
refusing a tampered mirror.
