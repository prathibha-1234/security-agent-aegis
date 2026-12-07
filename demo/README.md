# Render deploy (read-only public demo)

This folder contains a sanitized demo DB (`demo/demo.db`) for the public read-only dashboard.

## Render (recommended)
1. Push this repo to GitHub (do **not** commit `.env`, `config.yaml`, or `data/`).
2. In Render: **New +** -> **Blueprint** (or **Web Service**) and select the repo.
3. If using Blueprint, Render reads `render.yaml` and creates `security-aegis`.
4. If using Web Service manually:
   - Runtime: **Docker**
   - Name: `security-aegis` (gives `https://security-aegis.onrender.com` if available)
   - Health check path: `/api/info`
   - Env vars:
     - `AEGIS_DEMO_USER=testing@123567`
     - `AEGIS_DEMO_PASSWORD=ASBNHF`
5. Deploy. Open the URL.

## What the public demo exposes
- Read-only dashboard only (`--read-only --demo-db demo/demo.db`)
- Login required (username/password)
- No scan launch, no config, no raw `data/aegis.db`

## Local run (same as deploy)
```powershell
python -m aegis dashboard --demo-db demo/demo.db --read-only --auth-user testing@123567 --auth-password ASBNHF --host 127.0.0.1 --port 8788
```
