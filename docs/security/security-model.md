# Security Model

## Security objectives

NovoSecure may handle security alarms, device controls and private video. It must protect confidentiality, integrity and availability.

## Identity and authorization

The planned multi-user model includes role-based permissions. Initial role concepts:

- **Owner:** full installation ownership and recovery authority.
- **Administrator:** manage users, devices and system settings within assigned permissions.
- **Operator:** operate permitted devices, alarms and workflows.
- **Viewer:** view permitted status and recordings without control privileges.

Final permissions should be granular and deny by default.

## Authentication and sessions

- Use Argon2id for password hashing.
- Use secure, HttpOnly and SameSite cookies.
- Require CSRF protection for cookie-authenticated state-changing requests.
- Rate-limit login and recovery endpoints.
- Support optional TOTP multi-factor authentication.
- Provide session revocation and security-event auditing.

## Device credentials

Device credentials must be encrypted at rest. Access to decrypted credentials should be limited to the integration component that needs them. Never include credentials in logs, error messages, exports or ordinary API responses.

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
- Doorbell events may request a short, 30-second monitor display session.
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
