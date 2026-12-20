# Threat model

## Assets

| Asset | Why it matters |
|-------|----------------|
| Root CA private key | Whoever holds it can make any certificate the apps trust. |
| Intermediate CA private key | Can issue publisher/approver certificates until revoked. |
| Publisher and approver keys | Two of them together can ship a release. |
| Release artifacts | Run with the user's privileges on every device. |
| CRLs | Tell clients which keys are no longer trusted. |
| Audit log | Evidence of who published what, and when. |
| Private builds | Unreleased code that must stay confidential. |

## Attackers

- **Mallory on the network or a mirror**: can read, change, block, delay and replay
  anything between the server and clients.
- **Mallory with a stolen key**: has one publisher or approver private key.
- **Malicious insider**: a real employee with one role.
- **Compromised update server**: full control of the server and its database.
- **Rogue CA lookalike**: builds a CA with identical names.

Out of scope: a compromised end-user device, a compromised build machine before
signing (reproducible builds would address this), and the offline Root CA machine
itself being compromised.

## Attacks and defences

| # | Attack | Defence | Check / component | Demo |
|---|--------|---------|-------------------|------|
| 1 | Swap the download for malware | SHA-256 + size in the signed manifest | Check 4 | 1 |
| 2 | Edit the manifest (e.g. its hash) | Signatures cover the canonical manifest | Check 3 | 2 |
| 3 | Corrupt or forge a signature | Ed25519 verification | Check 3 | 2b |
| 4 | Look-alike CA with the same names | Root pinned in the app; signature chain | Check 1 | 3 |
| 5 | Impersonation (real certs, own key) | Signature must verify with the cert's key | Check 3 | 4 |
| 6 | Insider publishes alone | Two roles, two different people | Checks 1 and 3 | 4b |
| 7 | Stolen key used after revocation | Signed CRLs, revocation reasons | Check 2 | 5, 7 |
| 8 | Mirror hides the CRL | Fail closed: no current CRL, no update | Check 2 | 7b |
| 9 | Mirror serves an older CRL | Remember highest authentic CRL number | Check 2 | 7c |
| 10 | Downgrade to an old signed release | Version must increase | Check 5 | 6b |
| 11 | Replay an expired manifest | Manifest expiry, no future dates | Check 6 | 6c |
| 12 | Serve another app's valid release | App name must match | Check 5 | tests |
| 13 | Endless or oversized download | Download capped at manifest size | Check 4 | tests |
| 14 | Steal a key file from disk | Argon2id + AES-256-GCM keystore | keystore | tests |
| 15 | Tamper with a key file | GCM tag over header and ciphertext | keystore | tests |
| 16 | Read a private build in transit | Hybrid X25519 + AES-256-GCM | `scs encrypt` | tests |
| 17 | Reorder or truncate an encrypted build | STREAM nonces with counter + last flag | hybrid | tests |
| 18 | Upload an unapproved release to the server | Publish gate | server | walkthrough |
| 19 | Roll back the server's CRL | CRL number must increase on upload | server | tests |
| 20 | Forge a login token / `alg: none` | HS256 only, issuer and expiry required | server | tests |
| 21 | Edit or delete audit entries | Hash chain + Ed25519 signature per entry | server | tests |
| 22 | XSS through names in the dashboard | `textContent` only, strict CSP | dashboard | tests |
| 23 | Compromised server serves bad releases | Clients verify everything themselves | client | design |
| 24 | Intermediate CA key stolen | Root revokes it; rotate | `scs ca rotate` | tests |

## Known limits

- **CRL window.** A client that has never seen the newest CRL accepts an older CRL
  until its `nextUpdate` (7 days). Shorter CRL lifetimes shrink this window at the
  cost of more frequent republishing.
- **Clock trust.** Expiry checks use the device clock. An attacker who controls the
  clock can stretch freshness windows. A signed timestamp service would fix this.
- **Freeze attack.** An attacker who blocks all updates can keep a client on its
  current version. The client can detect this (no successful check for a long time)
  but can't prevent it.
- **Root compromise.** If the offline Root key leaks, every app has to be updated
  by other means. This is why it stays offline and is used only to sign the
  Intermediate and the Root CRL.
- **Two colluding insiders** with different roles can ship a release. The audit log
  records exactly who did it.
- **Build pipeline.** Signing proves who released a file, not that it was built from
  the reviewed source.
