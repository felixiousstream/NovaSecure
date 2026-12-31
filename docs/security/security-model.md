# Security Model

## Security objectives

NovoSecure may handle security alarms, device controls and private video. It must protect confidentiality, integrity and availability.

## Identity and authorization

User management supports role-based accounts. Current roles:

- **Owner:** full installation ownership and recovery authority.
- **Administrator:** manage users, devices and system settings within assigned permissions.
- **Operator:** operate permitted devices, alarms and workflows.
- **Viewer:** view permitted status and recordings without control privileges.

Owner and administrator accounts can use the administration APIs. Only owners
can grant administrator privileges or change administrator accounts. Operators
and viewers do not receive administrative access through these APIs. This is
an initial role boundary, not a complete per-room or per-device permission
matrix.

## Authentication and sessions

- Use Argon2id for password hashing.
- Use secure, HttpOnly and SameSite cookies.
- Mark session cookies Secure; serve the dashboard through HTTPS outside localhost.
- Require the per-session CSRF token in `X-CSRF-Token` for cookie-authenticated
  state-changing requests; bearer-token clients do not use ambient cookies.
- Lock login attempts for 15 minutes after five failed attempts for the same normalized email address.
- Lock monitor PIN verification for five minutes after five failed attempts.
- Support optional TOTP multi-factor authentication.
- Provide session revocation and security-event auditing.

## Device credentials

Tapo account passwords are encrypted at rest with XChaCha20-Poly1305 using
`NOVOSECURE_SECRETS_KEY`, provisioned outside the repository. The account
email is authenticated as associated data to prevent moving an encrypted
password between accounts. Losing or rotating the key without migration
makes stored credentials unrecoverable. Access to decrypted credentials is
limited to the Tapo adapter request that needs them. Never include
credentials in logs, error messages, exports or ordinary API responses.

Home Assistant access tokens are encrypted at rest with the same key and
authenticated encryption, using a distinct associated-data context. They are
never returned by the Home Assistant status endpoint. The bridge disables
HTTP redirects so a configured server cannot redirect an authorization
header to another host. HTTPS is required except for HTTP loopback addresses
on the NovoSecure host.

## Tablet kiosk identities

Kiosk enrollment codes are random, stored only as SHA-256 hashes, expire after
10 minutes, and are consumed once when exchanged for a kiosk bearer token.
The persistent kiosk token is also stored only as a hash server-side. Kiosk
requests can read only the selected widgets and device allowlist; physical
control is disabled by default and, when explicitly enabled, is limited to
selected supported local Tapo plugs. Re-pairing replaces the current token;
removing a kiosk revokes it immediately.

The kiosk browser stores its scoped token in `localStorage` so the tablet can
resume after a browser restart. Treat a kiosk as a managed device, use HTTPS,
and revoke its identity if the tablet is lost or repurposed.

## Network security

- Use TLS for browser and remote access.
- Do not expose PostgreSQL or internal media services directly to the public internet.
- Do not require direct public port forwarding to cameras.
- Treat device discovery responses and all network input as untrusted.
- Restrict outbound and inbound network access where practical.
- Optional remote access should use an authenticated, encrypted outbound tunnel or relay architecture.

## Video privacy

- Enforce per-user camera and recording permissions.
- Create live sessions only on explicit user request.
- Doorbell event visibility is owner/administrator configurable from 5 to 300
  seconds (30 seconds by default).
- Stop unused live sessions.
- Protect recording URLs against unauthorized reuse.
- Audit sensitive playback, export and deletion operations.
- Apply configured retention and protected-recording rules.

## Monitor PIN and security modes

Monitor PINs are stored as Argon2id hashes. Changing between `home_disarmed`,
`home_armed` and `away_armed` requires the PIN on every change. The PIN is
never returned by the API.

Alarm events in armed modes are active for at most 60 seconds and can be
acknowledged earlier. The dashboard produces the audible warning locally and
stops it on acknowledgement or expiry. Browser audio therefore requires an
open, interactive dashboard.

## Updates and backups

- Verify update signatures and artifact integrity.
- Back up data before schema migrations.
- Provide documented restore procedures.
- Encrypt backups that contain credentials or sensitive metadata.
- Avoid automatic destructive migrations without recovery safeguards.

## Audit logging

Record security-relevant actions such as logins, permission changes, device credential updates, camera access, exports, deletions and administrative changes. Logs must not contain secrets or unnecessary personal data.
