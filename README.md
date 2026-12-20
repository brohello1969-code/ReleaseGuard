# ReleaseGuard

PKI-based signed software updates and supply chain security, in Python 3.12.

A release only installs on an end user's device if the updater can verify six things:

1. **Chain of trust**: each signer's certificate chains to the Root CA pinned in the
   app, every certificate is inside its validity dates, and each signer has the right role.
2. **Revocation**: no certificate is on a current, signed CRL. No current CRL means no
   update, and an older CRL than one already seen is refused.
3. **Signatures**: a **publisher** and an **approver** signature, from two different
   people, over this exact manifest.
4. **Hash**: the downloaded file's size and SHA-256 match the signed manifest.
5. **Version**: it is the right app and newer than what is installed (no downgrades).
6. **Freshness**: the manifest has not expired and is not dated in the future (no replay).

See `docs/design-decisions.md` for why each piece is built the way it is,
`docs/threat-model.md` for what it defends against, and the architecture diagram in
the project files (`architecture/secure-update-architecture.pdf`).

## Layout

```
src/releaseguard/
  crypto/     keys.py (Ed25519, X25519), hashing.py (streamed SHA-256), hybrid.py (encryption)
  keystore/   private keys encrypted with Argon2id + AES-256-GCM
  pki/        Root + Intermediate CA, role certificates, signed CRLs, chain verification,
              CA records, rotation
  release/    manifest + publisher/approver signatures
  server/     FastAPI update server: publish gate, JWT login, SQLite, signed audit log,
              dashboard (static/)
  client/     updater client with the six checks
  demo.py     attack demo (scs demo)
  cli.py      `scs` command-line tool
tests/        pytest suite (one test per attack, plus end-to-end)
docs/         design decisions and threat model
demo/         attack demo and a real CLI + server walkthrough
web/          notes on the dashboard
```

## Install

```bash
git clone <repo-url> releaseguard
cd releaseguard
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install --upgrade pip
pip install -e ".[dev]"
```

## Quick start

```bash
scs demo                          # 14 attack/defence scenarios
bash demo/cli_walkthrough.sh      # the same story with the real CLI and server
```

### The full flow by hand

Passphrases are prompted for. For scripts, set `SCS_PASSPHRASE`.

```bash
# CA (Root stays offline; Intermediate signs day to day)
scs keygen --out root.key
scs keygen --out inter.key
scs ca init-root --key root.key --out root.pem
scs ca init-intermediate --root-key root.key --root-cert root.pem \
    --pubkey inter.key.pub.pem --out inter.pem

# People
scs keygen --out alice.key
scs ca issue --ca-key inter.key --ca-cert inter.pem --pubkey alice.key.pub.pem \
    --name Alice --role publisher --out alice.pem
scs keygen --out bob.key
scs ca issue --ca-key inter.key --ca-cert inter.pem --pubkey bob.key.pub.pem \
    --name Bob --role approver --out bob.pem
scs ca crl --ca-key root.key --ca-cert root.pem --out root.crl
scs ca crl --ca-key inter.key --ca-cert inter.pem --out inter.crl

# Release: Alice signs, Bob reviews and cosigns, anyone verifies
scs sign app.zip --name demo-app --version 1.0.0 --key alice.key --cert alice.pem --chain inter.pem
scs cosign app.zip --key bob.key --cert bob.pem --chain inter.pem \
    --root root.pem --crl root.crl --crl inter.crl
scs verify app.zip --root root.pem --crl root.crl --crl inter.crl

# Server, then the updater on a user's device
scs server add-user alice --role publisher --root root.pem
scs server run --root root.pem          # dashboard: http://127.0.0.1:8000/dashboard
scs update --name demo-app --root root.pem --install-dir ./device --server http://127.0.0.1:8000
```

### Key lifecycle

```bash
scs ca revoke --ca-key inter.key --ca-cert inter.pem --cert alice.pem \
    --reason keyCompromise --out inter.crl
scs ca rotate --ca-key inter.key --ca-cert inter.pem --old-cert alice.pem \
    --pubkey alice2.key.pub.pem --out alice2.pem --crl-out inter.crl
scs ca list --ca-cert inter.pem
```

### Private builds

```bash
scs keygen --type x25519 --out bob.enc.key
scs encrypt build.zip --to bob.enc.key.pub.pem     # -> build.zip.enc
scs decrypt build.zip.enc --key bob.enc.key --out build.zip
```

## Server API

Interactive docs at `/docs`. Public: `GET /releases`, `/releases/{name}/latest`,
`/releases/{name}/{version}/manifest|signatures|artifact`, `/crls`, `/crls/status`.
Logged in: `POST /releases`. Admin: `POST /crls`, `GET /audit`, `GET /audit/verify`.

## Docker

```bash
docker build -t releaseguard .
docker run -p 8000:8000 -v "$PWD/root.pem:/config/root.pem:ro" \
  -v releaseguard-data:/data -e SCS_PASSPHRASE=... releaseguard
```

## Checks

```bash
pytest                       # tests
ruff check . && ruff format --check .
bandit -r src                # static security analysis
pip-audit --skip-editable    # known-vulnerable dependencies
```

CI (`.github/workflows/ci.yml`) runs tests, lint, the attack demo, bandit,
pip-audit and a Docker build on every push to `main` and every pull request.

## Licence

MIT, see [LICENSE](LICENSE).
