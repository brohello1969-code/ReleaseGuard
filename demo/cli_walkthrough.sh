#!/usr/bin/env bash
# End-to-end walkthrough with the real CLI and the real server:
# CA setup -> Alice signs -> Bob cosigns -> upload through the publish gate ->
# the updater installs -> Mallory tampers with a mirror -> the updater refuses.
#
# Usage: bash demo/cli_walkthrough.sh   (needs `pip install -e .`)
set -euo pipefail

WORK="$(mktemp -d)"
PORT="${PORT:-8765}"
SERVER="http://127.0.0.1:${PORT}"
export SCS_PASSPHRASE="demo passphrase"      # demo only; real use prompts for it
export SCS_USER_PASSWORD="demo user password"
cd "$WORK"
echo "Working in $WORK"
step() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

step "CA: offline Root and online Intermediate"
scs keygen --out root.key
scs keygen --out inter.key
scs ca init-root --key root.key --out root.pem
scs ca init-intermediate --root-key root.key --root-cert root.pem \
    --pubkey inter.key.pub.pem --out inter.pem

step "CA: certificates for Alice (publisher) and Bob (approver)"
scs keygen --out alice.key
scs keygen --out bob.key
scs ca issue --ca-key inter.key --ca-cert inter.pem --pubkey alice.key.pub.pem \
    --name Alice --role publisher --out alice.pem
scs ca issue --ca-key inter.key --ca-cert inter.pem --pubkey bob.key.pub.pem \
    --name Bob --role approver --out bob.pem
scs ca crl --ca-key root.key --ca-cert root.pem --out root.crl
scs ca crl --ca-key inter.key --ca-cert inter.pem --out inter.crl

step "Alice builds and signs demo-app 1.0.0; Bob reviews and cosigns"
echo "genuine app 1.0.0" > demo-app-1.0.0.zip
scs sign demo-app-1.0.0.zip --name demo-app --version 1.0.0 \
    --key alice.key --cert alice.pem --chain inter.pem
scs cosign demo-app-1.0.0.zip --key bob.key --cert bob.pem --chain inter.pem \
    --root root.pem --crl root.crl --crl inter.crl
scs verify demo-app-1.0.0.zip --root root.pem --crl root.crl --crl inter.crl

step "Start the update server and upload through the publish gate"
scs server add-user admin --role admin --root root.pem --data-dir srv
scs server add-user alice --role publisher --root root.pem --data-dir srv
scs server run --root root.pem --data-dir srv --port "$PORT" > server.log 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sf "$SERVER/health" > /dev/null && break; sleep 0.2; done

token() {
  curl -sf -X POST "$SERVER/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$1\",\"password\":\"$SCS_USER_PASSWORD\"}" |
    python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}
ADMIN="$(token admin)"
for ca in root inter; do
  curl -sf -X POST "$SERVER/crls" -H "Authorization: Bearer $ADMIN" \
    -F "crl=@$ca.crl" -F "issuer_cert=@$ca.pem"; echo
done
ALICE="$(token alice)"
curl -sf -X POST "$SERVER/releases" -H "Authorization: Bearer $ALICE" \
  -F "artifact=@demo-app-1.0.0.zip" \
  -F "manifest=@demo-app-1.0.0.zip.manifest.json" \
  -F "signatures=@demo-app-1.0.0.zip.sigs.json"; echo

step "End user's updater installs from the server"
scs update --name demo-app --root root.pem --install-dir device --server "$SERVER"

step "Mallory publishes an unapproved 1.1.0 to the server: the gate refuses"
echo "malware" > demo-app-1.1.0.zip
scs sign demo-app-1.1.0.zip --name demo-app --version 1.1.0 \
    --key alice.key --cert alice.pem --chain inter.pem
curl -s -X POST "$SERVER/releases" -H "Authorization: Bearer $ALICE" \
  -F "artifact=@demo-app-1.1.0.zip" \
  -F "manifest=@demo-app-1.1.0.zip.manifest.json" \
  -F "signatures=@demo-app-1.1.0.zip.sigs.json"; echo

step "Mallory's mirror: genuine-looking 1.1.0 with swapped bytes"
mkdir mirror
cp root.crl inter.crl mirror/
echo "genuine app 1.1.0" > mirror/demo-app-1.1.0.zip
scs sign mirror/demo-app-1.1.0.zip --name demo-app --version 1.1.0 \
    --key alice.key --cert alice.pem --chain inter.pem
scs cosign mirror/demo-app-1.1.0.zip --key bob.key --cert bob.pem --chain inter.pem \
    --root root.pem --crl root.crl --crl inter.crl
echo "MALWARE!!! 1.1.0" > mirror/demo-app-1.1.0.zip
scs update --name demo-app --root root.pem --install-dir device --mirror mirror || true
scs status --install-dir device

step "Audit log (admin)"
curl -sf "$SERVER/audit/verify" -H "Authorization: Bearer $ADMIN"; echo
