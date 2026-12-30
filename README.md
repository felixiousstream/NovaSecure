# NovoSecure

**NovoSecure** is a self-hosted security and smart-home platform designed to bring devices from multiple manufacturers into one web interface.

The project aims to provide local-first device management, event handling, alarms, automations, notifications and video recording. Cloud services are optional; core local functionality should remain usable without a cloud connection.

> **Project status:** Planning and specification. Device compatibility and integrations are under development and must not be considered production-ready until individually tested.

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

The current technical direction is a Rust backend with Tokio and Axum, PostgreSQL, and a React/TypeScript web frontend. Video delivery is planned around WebRTC for live viewing and browser-compatible playback formats where required. These are architectural targets, not a claim that the implementation already exists.

## Security

Please do not report exploitable vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md).

## License

No license has been selected yet. Until a license is added, all rights remain reserved by the respective copyright holder. Do not assume that the repository is open source or that its contents may be reused.
