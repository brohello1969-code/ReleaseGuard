# Web dashboard

The dashboard is served by the update server at `/dashboard` (and `/` redirects
there). Its files live inside the package so they ship with it:
`src/releaseguard/server/static/` (`dashboard.html`, `dashboard.js`, `dashboard.css`).

- **Releases**: everything that passed the publish gate, with publisher, approver
  and SHA-256.
- **Revocation**: each CA's current CRL, how many certificates it revokes, and a
  warning before it goes stale (clients refuse updates with a stale CRL).
- **Publish**: upload an artifact, its manifest and its signatures through the
  publish gate (publisher, approver or admin login). Refusals show the exact reason.
- **Audit log** (admin): the signed, hash-chained log, with a live integrity check.

Security: plain HTML/JS with no third-party code; a strict Content-Security-Policy
(`script-src 'self'`, no inline scripts); all server data is written with
`textContent`, never `innerHTML`; the login token lives in `sessionStorage` and is
dropped when the tab closes.

Run it: `scs server run --root root.pem` and open http://127.0.0.1:8000/dashboard.
