# AI assistance log

> Keep this file honest and update it while developing. The entries below are an initial record of design decisions and issues to verify, not a claim that every item has already been independently tested.

## 2026-12-05 — Initial architecture
- Asked AI to propose a small Flask/PostgreSQL architecture for private document sharing.
- AI suggested signed URLs as a possible sharing mechanism. Rejected that approach because a previously issued URL could remain valid after revocation.
- Chosen approach: opaque document IDs, private disk storage, and fresh database authorization on every view/download request.

## 2026-12-05 — Audit integrity
- AI initially described append-only ORM hooks as tamper-proof. That claim is too strong: a database owner can bypass application hooks.
- Corrected documentation to distinguish application-level append-only protection from database-level immutability and independent hash anchoring.
- Follow-up required: add PostgreSQL trigger/permissions and test a direct SQL UPDATE/DELETE denial in the deployed database.

## 2026-12-05 — Security test review
- Added tests for private-by-default access, view-only download denial, immediate revoke, and non-owner share/revoke denial.
- Follow-up required: run the test suite, inspect failures, add owner/admin delete tests, and test simultaneous share/revoke requests.
