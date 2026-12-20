# ReleaseGuard

PKI-based signed software updates and supply chain security, in Python 3.12.

A release only installs on an end-user device if the updater can verify that:

1. the signer's certificate chain leads to the pinned Root CA,
2. every certificate is within its validity dates,
3. no certificate is on the signed revocation list (CRL),
4. the release carries both a **publisher** and an **approver** signature,
5. the SHA-256 of the artifact matches the signed manifest, and
6. the version is newer than the one installed (no rollback/replay).

See the architecture diagram in the project files (`architecture/secure-update-architecture.pdf`).

## Layout

```
src/releaseguard/
  crypto/     Ed25519 signatures, streamed SHA-256, AES-GCM + X25519
  pki/        Root + Intermediate CA, X.509 v3 certs with role field, signed CRL
  keystore/   Private keys encrypted with Argon2id + AES-GCM
  server/     FastAPI update server, JWT auth, SQLite, publish gate, audit log
  client/     Updater client that verifies before it installs
  cli.py      `scs` command-line tool
tests/        pytest suite
docs/         design notes and threat model
demo/         end-to-end attack/defence demo
web/          web dashboard (review queue, audit viewer)
```

## Requirements

- Python 3.12 or newer
- git

## Install (development)

```bash
git clone <repo-url> releaseguard
cd releaseguard
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install --upgrade pip
pip install -e ".[dev]"
```

## Run checks

```bash
pytest                 # tests
ruff check .           # lint
ruff format --check .  # formatting
scs version            # CLI smoke test
```

## Build

```bash
pip install build
python -m build        # produces dist/releaseguard-*.whl and .tar.gz
```

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs ruff and pytest on Python 3.12
for every push to `main` and every pull request.

## Licence

MIT, see [LICENSE](LICENSE).
