# XHub — Render deployment package

XHub is an animation-project hub with a GitHub-inspired dark interface. This package is adapted for Render and keeps the Flask API, project/repository model, uploads, commit history, playback, issues and comments.

## What is included

- Flask backend with SQLite for local development and PostgreSQL for production.
- S3-compatible object storage for uploaded animation files (Cloudflare R2 is one compatible option).
- Static frontend separated into `static/index.html`, `static/app.css` and `static/app.js`.
- Render Blueprint (`render.yaml`) and health check (`/healthz`).
- Security headers, strict external-script CSP, same-origin request checks, HttpOnly session cookies, password hashing, upload limits, path validation and database-backed authentication throttling.
- Real email-based registration: a cryptographically random 10-digit, single-use verification code is sent through an HTTPS email API, expires after 10 minutes, and is limited to five incorrect attempts. Login accepts username or verified email.
- Tests and dependency audit workflow.

## Deploy to Render

1. Upload this folder to a new private GitHub repository. Do not upload `.env`, database files, access keys, or user data.
2. Create a PostgreSQL database with a provider you choose and copy its **internal/external connection URL** as appropriate.
3. Create an S3-compatible bucket for uploads. For Cloudflare R2, create an S3 API token and note the endpoint, bucket, access key and secret.
4. In Render, choose **New → Blueprint** and connect the GitHub repository. Render reads `render.yaml`.
5. Set the secret environment variables on the Render service:
   - `DATABASE_URL`
   - `S3_ENDPOINT`
   - `S3_BUCKET`
   - `S3_KEY`
   - `S3_SECRET`
   - `RESEND_API_KEY`, `EMAIL_FROM`
   - `OTP_PEPPER` (Render generates this automatically from the Blueprint)
6. If this is an existing Render service rather than a new Blueprint, add `RESEND_API_KEY`, `EMAIL_FROM` and `OTP_PEPPER` manually in its Environment settings; Render does not re-prompt for `sync: false` variables on later Blueprint updates.
7. Deploy. Open `/healthz`; it should return `ok`.

**Important:** Render's free web-service filesystem is ephemeral. This package intentionally refuses to start in a Render environment unless PostgreSQL and S3-compatible storage are configured, to avoid silently losing accounts, projects or uploaded files after a restart/redeploy. Free-plan availability, database duration/limits and storage pricing are controlled by the providers and can change; check their current terms. A free web service may sleep when idle.

## Local development

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\\Scripts\\activate
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. Local mode uses SQLite and `data/blobs/`. Do not use local disk storage for production on Render.

## Environment variables

See `.env.example`. `DATABASE_URL` enables PostgreSQL. All four S3 settings (`S3_ENDPOINT`, `S3_BUCKET`, `S3_KEY`, `S3_SECRET`) enable object storage. `COOKIE_SECURE=true` is required for HTTPS cookies. Render's blueprint sets `PROXY_HOPS=1`; forwarded host headers are deliberately not trusted.

Email verification is sent through the Resend HTTPS API, so it works on Render Free without SMTP. Create an email API key, verify a sender domain with your email provider, then set `RESEND_API_KEY` and `EMAIL_FROM` (for example, `XHub <noreply@your-domain.com>`) in Render. Never commit the API key or `OTP_PEPPER` to GitHub.

Optional limits:

- `MAX_REQUEST_BYTES` — default 256 MiB per request.
- `MAX_UPLOAD_BYTES` — default 100 MiB per file.
- `TRUSTED_HOSTS` — optional comma-separated host allowlist.
- `DATA_DIR` — local-only SQLite/blob directory.

## Security checks

```bash
python -m pip install -r requirements-dev.txt
pytest -q
pip-audit -r requirements.txt
```

The dependency versions are pinned to releases checked against the advisories reviewed for this package. The audit workflow runs `pip-audit` on each push and weekly. Always rerun the audit immediately before a public launch because new CVEs and transitive dependency advisories can be published at any time.

## Current scope and limitations

This is a security-hardened starter, not a formal penetration test or a guarantee of zero vulnerabilities. The included rate limiter is database-backed and basic; for multi-instance/high-traffic deployments use a shared dedicated rate-limit service. Before opening public registration, add password reset, account/session management, moderation and abuse reporting, malware scanning/quarantine for uploads, backups and restore tests, and integration tests against the exact PostgreSQL and object-storage providers. Uploaded files are not malware-scanned by this version.

The editor currently stores and plays frame-sequence projects; it is not yet a full animation drawing/timeline editor.
