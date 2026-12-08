# XHub security notes

Review date: 2026-12-08. Scope: supplied Flask backend, browser frontend, dependency declarations and Render deployment configuration. This is a targeted source-hardening review, not a penetration test or formal certification.

## Implemented controls

- State-changing API requests require a custom request header; mismatched `Origin` and `Sec-Fetch-Site: cross-site` requests are rejected.
- Session identifiers are 256-bit random values; only SHA-256 hashes are stored. Cookies are HttpOnly, SameSite=Lax and Secure on HTTPS; sessions expire after seven days.
- Passwords are hashed with Werkzeug's password-hashing helpers; registration requires at least 12 characters and caps input length.
- Basic per-IP database throttling covers registration and login attempts.
- Request, multipart and per-file upload sizes are limited.
- Repository paths reject absolute paths, traversal, NUL bytes, drive paths and trailing dot/space segments.
- Potentially active uploaded formats are forced to download instead of being served inline.
- Blob responses are `private, no-store` because authorization can depend on repository visibility.
- External JavaScript is used with `script-src 'self'`; CSP and browser security headers are set. Inline style attributes remain allowed for the current layout.
- Forwarded host headers are not trusted by ProxyFix. Render proxy handling trusts only the configured client-IP and scheme hops.
- Render startup fails closed if PostgreSQL and S3-compatible storage are not configured, preventing silent persistence to Render's ephemeral filesystem.

## Dependency advisory notes

The runtime requirements pin Flask 3.1.3 and Werkzeug 3.1.9. The Werkzeug version is at or beyond the fix for CVE-2026-102598; Flask 3.1.3 is at the fix version for CVE-2026-27205. Gunicorn is pinned to 27.0.1, after the 27.0.0 fix line for CVE-2026-134820 and CVE-2026-134821 reported by public trackers. Jinja2 is explicitly pinned to 3.1.6 to include the published sandbox fix; certifi is pinned to the 2026.10.19 release checked during preparation. Psycopg and Boto3 are pinned to current releases checked during preparation.

References:
- https://nvd.nist.gov/vuln/detail/CVE-2026-27205
- https://nvd.nist.gov/vuln/detail/CVE-2026-102598
- https://security-tracker.debian.org/tracker/source-package/gunicorn
- https://pypi.org/project/Jinja2/3.1.6/
- https://pypi.org/project/certifi/
- https://pypi.org/project/gunicorn/
- https://pypi.org/project/boto3/
- https://www.psycopg.org/download/
- https://flask.palletsprojects.com/en/stable/web-security/

## Required release gate

Run `pip-audit -r requirements.txt` against the exact resolved deployment environment immediately before launch. The full transitive dependency graph is resolved at build time; a static source review cannot certify it as free of known CVEs. Re-run the audit on every dependency update and at least weekly.

## Remaining risks / work

- No malware scanning or quarantine for uploaded media/files.
- Password reset, account deletion and user-facing session revocation are not yet implemented.
- Basic database rate limiting is not a substitute for a distributed rate-limit service.
- Backups, restore drills, monitoring and provider-specific integration tests must be configured.
- Review privacy, moderation, abuse-reporting and copyright processes before opening registration publicly.


## Email verification

New accounts remain pending until the owner enters the 10-digit email code. Codes are generated with the operating system CSPRNG, stored only as keyed HMAC digests, expire after 10 minutes, and are single-use. Five incorrect attempts invalidate the pending registration. Resends are rate-limited to once per 60 seconds. Configure the email API key, verified sender address and a persistent high-entropy `OTP_PEPPER` through the hosting provider's secret environment settings. Do not commit secrets.
