# Deployment

## Supported platform targets

- Linux servers
- ARM64
- x86-64

Windows and macOS server deployments are not planned.

## Deployment models

### Standalone Linux installation

A standalone installation should run the backend as a managed system service, with the web frontend served by the application or a configured web server/reverse proxy.

The installation should provide:

- Dedicated service account.
- Restricted filesystem permissions.
- Persistent configuration and data directories.
- PostgreSQL connection configuration.
- Health checks and structured logs.
- Upgrade and rollback procedures.

### YunoHost

The YunoHost deployment should run NovoSecure's backend as a separate long-running Linux service. YunoHost's domain routing/reverse proxy should forward requests to the local service.

A simple static/PHP web-app wrapper is not a substitute for managing the Rust backend process. A dedicated YunoHost package is the preferred long-term integration path.

## Network and TLS

The web interface should be accessed over HTTPS. Internal backend and media endpoints should not be exposed publicly unless explicitly required and protected.

## Storage

Configure application data, database data and video storage separately where possible. Video storage can grow rapidly; monitor free space and verify that the selected filesystem supports the expected workload.

## Updates

The update system should support automatic and manual update modes, stable and beta channels, signature verification, backups, database migrations and rollback where feasible.

## Production readiness

Do not deploy experimental builds to protect real premises until authentication, authorization, backup/restore, update and device-failure behavior have been tested.
