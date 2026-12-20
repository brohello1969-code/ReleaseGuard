# Design decisions

Each section says what was chosen, why, and what was rejected.

## 1. Ed25519 for every signature

**Chosen:** Ed25519 for the Root CA, the Intermediate CA, publishers, approvers and
the server's audit log.

**Why:** It is deterministic (no per-signature random number that can leak the key
if it is weak, the failure that broke the PS3 and many ECDSA wallets), signatures
and keys are small (64 and 32 bytes), it is fast, and it has no parameter choices to
get wrong. It is supported in X.509 (RFC 8410) by the `cryptography` library.

**Rejected:** RSA (large keys, padding choices: PKCS#1 v1.5 vs PSS), ECDSA P-256
(needs a good random nonce for every signature).

## 2. A two-level PKI: offline Root, online Intermediate

**Chosen:** A self-signed Root CA (`pathLen=1`) that only signs the Intermediate CA
and its own CRL, and an Intermediate CA (`pathLen=0`) that issues publisher and
approver certificates.

**Why:** The Root key is the most valuable secret in the system, because every app
pins its certificate. Keeping it offline means a server compromise can't steal it.
If the Intermediate is compromised, the Root revokes it and signs a new one; apps
don't need to change their pinned Root. Path length limits stop the Intermediate
from creating further CAs.

**Pinning:** The Root certificate ships with the app. The updater never accepts a
Root from the network, so an attacker who builds a look-alike CA (same names) fails
the chain check.

## 3. Roles inside certificates (Extended Key Usage)

**Chosen:** Each leaf certificate carries exactly one role, `publisher` or
`approver`, in the standard Extended Key Usage extension (marked critical) with
private OIDs under `2.25.<uuid>`.

**Why:** EKU is the X.509 field meant for "what may this key be used for". Making it
critical means software that doesn't understand it must reject the certificate.
The `2.25` arc lets anyone create OIDs from a UUID without registering, so they
can't collide. Leaf certificates are `CA:false` with only `digitalSignature` key
usage, so a stolen publisher key can't issue certificates.

## 4. Two-person rule: publisher + approver

**Chosen:** A release needs two signatures from two different people (different
keys and different names), each with the matching role.

**Why:** It defends against a single malicious insider and a single stolen key,
the pattern behind real supply chain attacks such as SolarWinds and the xz backdoor.
The role is part of the signed bytes
(`"releaseguard/manifest/v1" 0 role 0 manifest`), so a publisher's signature can't be
relabelled as an approval. The approver's tool (`scs cosign`) re-checks the
artifact's hash and the publisher's signature before adding its own.

## 5. The manifest, and what exactly is signed

**Chosen:** A small JSON manifest (name, version, file name, size, SHA-256, created,
expires). Signatures cover its *canonical* form (sorted keys, no spaces), and
parsing is strict: unknown fields, missing fields and wrong types are errors.

**Why:** Signing a small manifest instead of the whole file means the hash can be
checked while streaming, and the signature can be verified before downloading.
Canonical bytes avoid "same JSON, different bytes" problems. Strict parsing stops an
attacker from adding unsigned fields that some code might trust. File names must be
plain names, never paths (no `../` tricks on the server or client).

## 6. SHA-256, streamed

**Chosen:** SHA-256 over 1 MiB chunks, compared in constant time.

**Why:** SHA-256 is the standard choice with no practical attacks. Streaming means a
multi-gigabyte release never has to fit in memory. Downloads are capped at the size
in the signed manifest, so a hostile mirror can't send endless data.

## 7. Private keys at rest: Argon2id + AES-256-GCM

**Chosen:** Every private key file is encrypted. Argon2id (t=3, 64 MiB, p=4; the
second recommended setting in RFC 9106) turns the passphrase and a random 16-byte
salt into a 256-bit key. AES-256-GCM encrypts the key with a random 12-byte nonce.
The header (KDF settings, salt, nonce, key type) is GCM associated data.

**Why:** Argon2id won the Password Hashing Competition and is memory-hard, so
guessing passphrases on GPUs is expensive. GCM is authenticated: a wrong passphrase
or any change to the file (including the KDF settings) is detected. KDF limits are
checked before running Argon2, so a crafted file can't make the loader use
gigabytes of memory. Files are written `0600` and never overwritten.

**Rejected:** PBKDF2 (not memory-hard), unauthenticated AES-CBC.

## 8. Hybrid encryption for private builds

**Chosen:** A random AES-256-GCM content key encrypts the file in 64 KiB chunks. For
each recipient, a fresh ephemeral X25519 key does ECDH with the recipient's key, and
HKDF-SHA256 (salt = both public keys) derives a key that wraps the content key.

**Why:** Public-key encryption can only handle small data, so it protects a
symmetric key (the standard hybrid design, as in age, HPKE and PGP). Ephemeral keys
give each file its own wrapping key. Chunk nonces include a counter and a
last-chunk flag (the STREAM construction), so chunks can't be reordered, dropped or
truncated. The header's hash is in every chunk's associated data. Decryption writes
to a temporary file and keeps it only if every chunk authenticates.

**Note:** Encryption gives confidentiality only. Who made the file is proven by
signing the encrypted file's manifest.

## 9. Revocation with signed CRLs, failing closed

**Chosen:** Each CA publishes a signed CRL with a CRL number and a 7-day
`nextUpdate`. The updater requires a current CRL from every CA in the chain and
refuses if there isn't one. It remembers the highest authentic CRL number per CA and
refuses older ones. Entries carry reason codes (`keyCompromise`, `superseded`, ...).

**Why:** "Soft-fail" revocation (accept if the CRL is unavailable) is useless
against an attacker who can block the CRL. Failing closed plus CRL numbers stops a
mirror from hiding or rolling back revocations. CRLs work offline and from mirrors,
unlike OCSP, which needs a live responder.

**Trade-off:** CRLs must be republished at least weekly or clients stop updating
(the dashboard warns before they go stale).

## 10. Key rotation

**Chosen:** `scs ca rotate` issues a new certificate (same name and role) for a new
key and revokes the old one as `superseded` (or lets it expire with `--keep-old`).
It works for people and for the Intermediate CA.

**Why:** Regular rotation limits how long a silently stolen key is useful. Revoking
the old certificate means any signature made with the old key is refused from then
on. Each CA keeps its records (issued, revoked, CRL number) in a JSON file written
atomically.

**Root rotation** is deliberately manual: apps pin the Root, so a new Root has to be
shipped inside an app update that is still signed under the old Root.

## 11. Anti-rollback and freshness

**Chosen:** The updater refuses any version that is not higher than the installed
one, refuses the same version with different contents, refuses manifests that are
expired (default 30 days), dated in the future, or older than the installed one,
and refuses releases for a different app name.

**Why:** These stop freeze, downgrade and replay attacks (from The Update Framework's
threat list), where an attacker serves old but genuinely signed releases with known
bugs.

## 12. Server: a distribution point, not a trust anchor

**Chosen:** FastAPI + SQLite (SQLAlchemy 2.0). The publish gate runs the same checks
as the client, plus "no overwrite, no downgrade". Logins use Argon2id password
hashes and short-lived HS256 JWTs (only HS256 accepted, so `alg: none` is refused).

**Why:** The gate catches mistakes and attacks early and gives clear reasons, but
clients still verify everything themselves. A hacked server or a malicious mirror
can at worst refuse to serve updates; it can't make a client install a bad one.

## 13. Signed, hash-chained audit log

**Chosen:** Each audit entry's hash covers its content and the previous entry's
hash, and each hash is signed with the server's Ed25519 audit key (stored
encrypted).

**Why:** The chain makes edits, deletions and reordering detectable. The signature
stops someone with database access from recomputing the whole chain. `GET
/audit/verify` and the dashboard check it live.

## 14. Using libraries, not hand-made crypto

All primitives come from `cryptography` (OpenSSL / Rust backed) and `argon2-cffi`
(the reference Argon2 implementation). This project only composes them, and every
composition has tests for its failure cases (wrong key, bit flips, truncation,
replays, rollbacks).
