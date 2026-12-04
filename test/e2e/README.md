# Browser end-to-end checks (optional)

Not part of `npm test` (they need Chrome and Playwright for Python). They drive the real UI against a stubbed one-tenant
Zscaler API and cover: connect-and-load, recent simulations, shareable links, the Log Explorer → Simulator hand-off
with the bundle's user and device, phone width, and page errors — in either theme.

```
PORT=7812 node test/e2e/mock-tenant-server.js &
python3 test/e2e/make-identity-bundle.py /tmp/identity.zip
python3 test/e2e/features.e2e.py dark    # or light
```
Environment: `BASE` (default http://localhost:7812), `CHROME` (default /usr/bin/google-chrome), `BUNDLE`, `SHOTS`.
