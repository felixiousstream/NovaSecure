# NovoSecure

**NovoSecure** is a self-hosted security and smart-home platform designed to bring devices from multiple manufacturers into one web interface.

The project aims to provide local-first device management, event handling, alarms, automations, notifications and video recording. Cloud services are optional; core local functionality should remain usable without a cloud connection.

> **Project status:** Early implementation. Device compatibility, streaming and integrations are under development and must not be considered production-ready until individually tested.

## Goals

- One web interface for supported security and smart-home devices.
- Local-first operation with optional cloud capabilities.
- Linux server support on ARM64 and x86-64.
- Web-based clients; no separate native client required.
- Multi-user access with role-based permissions.
- Camera live view only when explicitly requested by a user.
- Continuous recording for compatible mains-powered cameras and event-based recording for compatible battery devices.
- Import of recordings stored on supported camera microSD cards.
- Secure installation, updates, backups and auditability.

## Planned integrations

| Manufacturer | Scope |
|---|---|
| Reolink | Direct camera integration where the model and firmware expose suitable interfaces; recording, live view, events and microSD import where supported |
| TP-Link Tapo | Broad ecosystem integration, including cameras, plugs, switches, lighting, sensors, hubs, doorbells, locks and supported appliances |
| Tuya | Planned support for verified Smart Life/Tuya devices, with local and cloud capabilities evaluated separately |
| X-Sense | Supported alarms, detectors and sensors; capabilities depend on the exact product and available interfaces |
| Telekom Speedport Smart 4 R | Planned local network status and connected-device visibility; router configuration is not assumed |
| Google TV | Planned local discovery and paired TV controls where the TV exposes a compatible Android TV Remote service |
| Philips TVs | Planned per-platform support; Google TV/Android TV models and Titan OS/SAPHI models require separate compatibility testing |

Compatibility is model- and firmware-dependent. NovoSecure will publish a compatibility matrix and will not claim universal support where a manufacturer does not expose a usable interface.

## Documentation

- [Architecture](docs/architecture/overview.md)
- [Backend architecture](docs/architecture/backend.md)
- [Video architecture](docs/architecture/video.md)
- [Device integration architecture](docs/architecture/integrations.md)
- [Security model](docs/security/security-model.md)
- [Deployment](docs/installation/deployment.md)
- [Compatibility policy](docs/integrations/compatibility.md)
- [Implementation plan and current-state inventory](docs/development/implementation-plan.md)
- [Contributing](CONTRIBUTING.md)
- [Support](SUPPORT.md)

## Technology direction

The current implementation uses a Rust backend with Tokio and Axum, PostgreSQL, and responsive HTML/CSS/JavaScript dashboards. Video delivery is planned around WebRTC for live viewing and browser-compatible playback formats where required. The backend and frontend are early implementations; rooms, scenes, automations, energy, continuous camera streaming and member invitations are not implemented yet.

## Development

The backend requires Rust 1.96 or newer:

```bash
cargo run
```

By default it listens on `127.0.0.1:8080`. Set `NOVOSECURE_BIND` to change the bind address. Session cookies are Secure; use HTTPS for browser access outside localhost.

Available endpoints:

- `GET /` — serves the browser dashboard directly
- `GET /dashboard` — browser dashboard and first-start setup
- `GET /kiosk` — restricted tablet dashboard
- `GET /assets/dashboard-background.png` — bundled dashboard background image
- `GET /api/v1/health` — service health
- `GET /api/v1/setup` — first-start setup status
- `POST /api/v1/setup` — complete setup after owner and monitor creation
- `GET /api/v1/security/mode` — current security mode
- `PUT /api/v1/security/mode` — change security mode with monitor PIN
- `POST /api/v1/security/events/doorbell` — create an application doorbell event (not connected to a physical camera)
- `POST /api/v1/security/events/alarm` — create an application alarm event in an armed mode (not connected to a physical sensor)
- `GET /api/v1/security/events/active` — poll active security events
- `POST /api/v1/security/events/{id}/acknowledge` — manually stop an alarm
- `POST /api/v1/auth/bootstrap` — create the initial owner account
- `POST /api/v1/auth/login` — create an authenticated session
- `POST /api/v1/auth/logout` — revoke the current session
- `GET /api/v1/auth/csrf` — retrieve the cookie session's CSRF token
- `GET /api/v1/auth/session-settings` — read the administrator-configured session duration
- `PUT /api/v1/auth/session-settings` — update the session duration in hours
- `GET /api/v1/admin/users` — list users and roles (owner/administrator)
- `POST /api/v1/admin/users` — create a user with viewer, operator or administrator role
- `PUT /api/v1/admin/users/{id}` — change a user's role, active state or password; revokes their sessions
- `GET /api/v1/admin/settings` — read global security settings
- `PUT /api/v1/admin/settings` — set the doorbell event display duration (5–300 seconds)
- `GET /api/v1/monitoring/status` — read database, uptime and resource counts
- `GET /api/v1/monitors` — list PIN-protected monitors
- `POST /api/v1/monitors` — create a PIN-protected monitor
- `POST /api/v1/monitors/{id}/unlock` — verify a monitor PIN
- `POST /api/v1/monitors/{id}/controls` — add an on/off control
- `PUT /api/v1/monitors/{monitor_id}/controls/{control_id}/state` — update the stored control state with the monitor PIN (does not operate a physical device)
- `POST /api/v1/integrations/tapo/accounts` — save Tapo account credentials encrypted at rest
- `POST /api/v1/integrations/tapo/sync` — discover and register Tapo devices on the local network (not cloud-account device import)
- `GET /api/v1/integrations/tapo/devices/{id}/power` — read a supported plug's actual state
- `PUT /api/v1/integrations/tapo/devices/{id}/power` — switch a supported plug and confirm by reading its actual state back
- `GET /api/v1/integrations/home-assistant` — read connection and entity-sync status without returning the access token
- `PUT /api/v1/integrations/home-assistant` — test Home Assistant API access and save the token encrypted
- `POST /api/v1/integrations/home-assistant/sync` — import supported Home Assistant entities
- `DELETE /api/v1/integrations/home-assistant` — revoke the saved Home Assistant connection
- `PUT /api/v1/integrations/home-assistant/devices/{id}/power` — control a supported Home Assistant switch or light and read back its state
- `GET /api/v1/integrations/home-assistant/devices/{id}/camera` — return a protected camera snapshot through NovoSecure
- `GET /api/v1/devices` — list registered devices
- `POST /api/v1/devices` — register a device
- `GET /api/v1/devices/{id}` — retrieve a registered device
- `GET /api/v1/kiosks` — list owner-managed tablet dashboards
- `POST /api/v1/kiosks` — create a restricted dashboard and one-use pairing code
- `PUT /api/v1/kiosks/{id}` — update a tablet dashboard's widgets and device allowlist
- `DELETE /api/v1/kiosks/{id}` — revoke and remove a tablet identity
- `POST /api/v1/kiosks/{id}/pairing-code` — revoke the current tablet token and issue a new 10-minute pairing code
- `POST /api/v1/kiosk/pair` — exchange a one-use pairing code for a scoped kiosk token
- `GET /api/v1/kiosk/dashboard` — fetch only the paired kiosk's configured dashboard data
- `POST /api/v1/kiosk/logout` — revoke the current tablet token
- `PUT /api/v1/kiosk/devices/{device_id}/power` — operate an allowed local Tapo plug when control is enabled

The dashboard provides overview, device, security, integration, tablet-dashboard, settings and administration views. Owners and administrators can manage users; only owners can grant the administrator role or modify administrator accounts. Roles are viewer, operator and administrator, with user changes revoking the affected sessions. Doorbell-event visibility uses a persistent duration between 5 and 300 seconds (default 30). Tablet dashboards support per-device names, locations, selected widgets and device allowlists. Pairing codes are single-use and expire after 10 minutes; the kiosk token is stored only as a hash on the server and can be revoked by deleting or re-pairing the kiosk. Optional kiosk control is restricted to selected supported local Tapo plugs.

The Home Assistant bridge requires an independently running Home Assistant 2026.9.0+ installation with the supplied Apache-2.0 `Tapo: Cameras Control` custom component installed and configured there. NovoSecure connects to Home Assistant's actual REST API, imports camera/light/switch/sensor entities, supports switch/light control and camera snapshots, and refreshes the inventory every five minutes once connected. This is not a TP-Link cloud-account integration or continuous live video stream. The bridge and component have not been verified against a live Home Assistant instance or physical cameras. Install the component in Home Assistant under `custom_components/tapo_control`; do not open camera ports to the public internet. Use HTTPS for remote Home Assistant endpoints; plain HTTP is accepted only for loopback addresses on the NovoSecure host. Enable **Tapo App → Me → Third-Party Compatibility** when required by the device.

## Local database

Start PostgreSQL for local development:

```bash
docker compose up -d postgres
DATABASE_URL=postgresql://novosecure:novosecure@127.0.0.1:5432/novosecure cargo run
```

Migrations run automatically on startup when `DATABASE_URL` is configured.

To store Tapo and Home Assistant credentials encrypted, configure a persistent
32-byte key outside the repository before connecting either integration:

```bash
openssl rand -base64 32
# Save the output in a secret manager, then export that same value at startup:
export NOVOSECURE_SECRETS_KEY="<persisted-base64-key>"
```

Keep this key in the deployment's secret manager and back it up separately
from PostgreSQL. Losing it makes encrypted integration credentials
unrecoverable. Never commit it or include it in diagnostic logs.

The current Tapo on/off adapter advertises only P100, P105, P110, P115, P125
and TP10 models. This code has not been hardware-tested; other discovered
models are imported without a `switch.power` capability and cannot be
controlled through these endpoints.

Login is temporarily locked after five incorrect passwords for an email address. A monitor PIN is locked for five minutes after five incorrect entries. Tapo discovery accepts only private, loopback or link-local IPv4 targets.

## Security

Please do not report exploitable vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md).

## License

No license has been selected yet. Until a license is added, all rights remain reserved by the respective copyright holder. Do not assume that the repository is open source or that its contents may be reused.
