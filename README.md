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
| X-Sense | Supported alarms, detectors and sensors; capabilities depend on the exact product and available interfaces |

Compatibility is model- and firmware-dependent. NovoSecure will publish a compatibility matrix and will not claim universal support where a manufacturer does not expose a usable interface.

## Documentation

- [Architecture](docs/architecture/overview.md)
- [Backend architecture](docs/architecture/backend.md)
- [Video architecture](docs/architecture/video.md)
- [Device integration architecture](docs/architecture/integrations.md)
- [Security model](docs/security/security-model.md)
- [Deployment](docs/installation/deployment.md)
- [Compatibility policy](docs/integrations/compatibility.md)
- [Contributing](CONTRIBUTING.md)
- [Support](SUPPORT.md)

## Technology direction

The current technical direction is a Rust backend with Tokio and Axum, PostgreSQL, and a React/TypeScript web frontend. Video delivery is planned around WebRTC for live viewing and browser-compatible playback formats where required. The backend is an early implementation; the frontend and media transport are not complete.

## Development

The backend foundation requires Rust 1.85 or newer:

```bash
cargo run
```

By default it listens on `127.0.0.1:8080`. Set `NOVOSECURE_BIND` to change the bind address.

Available endpoints:

- `GET /` — API availability
- `GET /dashboard` — browser dashboard and first-start setup
- `GET /assets/dashboard-background.png` — bundled dashboard background image
- `GET /api/v1/health` — service health
- `GET /api/v1/setup` — first-start setup status
- `POST /api/v1/setup` — complete setup after owner and monitor creation
- `GET /api/v1/security/mode` — current security mode
- `PUT /api/v1/security/mode` — change security mode with monitor PIN
- `POST /api/v1/security/events/doorbell` — request a 30-second doorbell display event
- `POST /api/v1/security/events/alarm` — trigger an alarm event in an armed mode
- `GET /api/v1/security/events/active` — poll active security events
- `POST /api/v1/security/events/{id}/acknowledge` — manually stop an alarm
- `POST /api/v1/auth/bootstrap` — create the initial owner account
- `POST /api/v1/auth/login` — create an authenticated session
- `POST /api/v1/auth/logout` — revoke the current session
- `GET /api/v1/auth/session-settings` — read the owner-configured session duration
- `PUT /api/v1/auth/session-settings` — update the session duration in hours
- `GET /api/v1/monitoring/status` — read database, uptime and resource counts
- `GET /api/v1/monitors` — list PIN-protected monitors
- `POST /api/v1/monitors` — create a PIN-protected monitor
- `POST /api/v1/monitors/{id}/unlock` — verify a monitor PIN
- `POST /api/v1/monitors/{id}/controls` — add an on/off control
- `PUT /api/v1/monitors/{monitor_id}/controls/{control_id}/state` — set a control state with the monitor PIN
- `POST /api/v1/integrations/tapo/accounts` — configure a Tapo account identifier
- `POST /api/v1/integrations/tapo/sync` — discover and register Tapo devices on the local network
- `GET /api/v1/devices` — list registered devices
- `POST /api/v1/devices` — register a device
- `GET /api/v1/devices/{id}` — retrieve a registered device

## Local database

Start PostgreSQL for local development:

```bash
docker compose up -d postgres
DATABASE_URL=postgresql://novosecure:novosecure@127.0.0.1:5432/novosecure cargo run
```

Migrations run automatically on startup when `DATABASE_URL` is configured.

## Security

Please do not report exploitable vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md).

## License

No license has been selected yet. Until a license is added, all rights remain reserved by the respective copyright holder. Do not assume that the repository is open source or that its contents may be reused.
