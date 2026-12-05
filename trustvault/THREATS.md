# TrustVault threat model

## Security boundary
All file bytes are stored outside the web root under random server-generated names. The browser receives only opaque document IDs. Every read/download route loads the document and re-checks the current owner or active grant in the database on that request. There are no public object-storage URLs or long-lived bearer links.

## Threats and controls

| Threat | Control | Test |
|---|---|---|
| Guess/change a document ID (IDOR) | Server loads document and checks owner/active grant; returns generic 404 | `test_private_by_default_and_idor_blocked` |
| Reuse access after revoke | Grant is checked live on each request; no cached permission or signed URL | `test_view_permission_cannot_download_and_revoke_is_immediate` |
| View-only user calls download endpoint directly | Download endpoint requires owner/admin or active `download` grant | Same test |
| Non-owner changes sharing/revokes/deletes | Owner/admin check on every mutation route | `test_non_owner_cannot_share_or_revoke` |
| Public file path exposure | Random storage name; files outside static directory; no direct route | Manual deployment check |
| CSRF against authenticated owner | Flask-WTF CSRF on forms; state changes use POST | Automated form tests and manual browser test |
| Password disclosure | Werkzeug scrypt password hashes; passwords never stored in plaintext | Inspect database values |
| Audit alteration via app | No audit edit/delete routes; SQLAlchemy update/delete hooks reject ORM changes | `test_audit_events_are_append_only_at_orm_layer` |
| Audit row tampering outside app | SHA-256 hash chain + admin verification endpoint | Call `/audit/verify` as admin after controlled DB tamper |

## Important limitations / production hardening
A hash chain detects changes only if an attacker cannot rewrite the entire chain and its trusted checkpoint. A database administrator or compromised application process could potentially rewrite all rows. For stronger tamper evidence, deploy database-level triggers/permissions that deny UPDATE/DELETE on audit rows, use a dedicated audit-writer role, and periodically anchor the latest hash in an independently controlled immutable log/WORM store. The current app-level SQLAlchemy hooks are defense-in-depth, not a substitute for DB privileges.

The sample uses local persistent disk for uploaded files. On deployment, ensure the platform's persistent disk is mounted and backed up. Do not use ephemeral instance storage for confidential documents.
