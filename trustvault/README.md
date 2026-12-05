# TrustVault

A private-by-default document-sharing application with server-side access checks and a hash-linked audit trail.

## Features
- Signup/login with scrypt password hashing and server-side sessions
- Private uploads with random storage names outside the static web directory
- Owner-controlled `view` and `download` grants
- Per-request authorization for every view and download
- Immediate revocation (no signed URLs or cached grants)
- Owner-only share/revoke/delete controls
- Security event audit records with a SHA-256 hash chain
- CSRF protection, security headers, and automated security tests

## Run locally
Python 3.11+ recommended.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env   # Windows; on macOS/Linux use cp
python app.py
```
Open http://127.0.0.1:5000.

Set a strong random `SECRET_KEY` before any non-local use. For local testing, SQLite is configured by default. Production must use PostgreSQL and persistent private file storage.

## Tests
```bash
pytest -q
```

## Deploy to Render
1. Push this repository to a private GitHub repository.
2. Create a Render Blueprint from the repository using `render.yaml`.
3. Confirm the PostgreSQL database and persistent disk are provisioned.
4. Set a fresh `SECRET_KEY`; keep `COOKIE_SECURE=1`.
5. Test signup, two separate users, upload, view grant, download grant, revoke, and direct endpoint attempts on the deployed URL.
6. Confirm `/audit/verify` with an admin account after adding an admin bootstrap procedure (do not expose admin signup publicly).

## Before submission — required work
- Add a safe, one-time admin bootstrap command; never allow users to self-select admin.
- Add DB-level triggers/permissions and external hash anchoring for stronger G5 guarantees.
- Add audit entries for any additional security-relevant events and test exactly-one semantics.
- Add migration tooling (Flask-Migrate/Alembic) rather than relying on `create_all` for production schema changes.
- Add owner/admin deletion tests and download-grant tests.
- Confirm platform disk persistence, backups, HTTPS, file type policy, malware scanning, rate limiting, and email verification.
- Review `THREATS.md` and `PROMPTS.md` with actual results; do not claim unrun tests passed.

## Security notes
This is a development starter, not a certified secure document vault. In particular, ORM hooks do not stop a database administrator from modifying audit records. Follow the production hardening section in `THREATS.md` before relying on it for real confidential documents.
