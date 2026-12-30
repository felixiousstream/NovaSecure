# Development Roadmap

This roadmap describes a proposed implementation order. It is not a release schedule.

The current implementation inventory and gated, concrete sequence are tracked
in [Implementation Plan and Current-State Inventory](implementation-plan.md).
The initial protocol research is documented, the platform foundation remains
partial, and no camera or Tapo model has been verified with hardware.

## Phase 1 — Specification

- Complete domain model and API contracts.
- Define role and permission matrix.
- Define event schema and capability identifiers.
- Establish compatibility test methodology.
- Define storage and retention behavior.

## Phase 2 — Platform foundation

- Rust backend skeleton and lifecycle.
- PostgreSQL schema and migrations.
- Authentication, sessions and user roles.
- API documentation and health endpoints.
- Web application shell.
- Standalone deployment and service management.

## Phase 3 — Device foundation

- Shared device model.
- Device registry and capability model.
- Manual onboarding.
- Network discovery with safe validation.
- Integration adapter interface.

## Phase 4 — Smart-home integrations

- Tapo local adapter using the Rust `tapo` crate, with capabilities discovered
  per model and function.
- TuyaLink MQTT only for provisioned devices with verified MQTT support;
  separate this from Tuya cloud/API integrations.
- X-Sense local MQTT investigation, followed by a separately identified cloud
  adapter only if local MQTT is unavailable and the cloud path is supportable.
- Read-only local monitoring for Telekom Speedport Smart 4 R, subject to a documented interface.
- Paired local controls for compatible Google TV / Android TV devices.
- Separate model-specific investigation for Philips Titan OS and SAPHI televisions.

## Phase 5 — Camera integration and media

- Reolink adapter boundary supporting composition of ONVIF, RTSP, CGI/HTTP
  and verified model-specific event sources.
- Reolink direct integration, gated on a specific camera model/firmware and
  hardware verification.
- Stream lifecycle management and on-demand live view.
- Recording ingestion/playback and camera microSD import only where verified.
- Retention and storage monitoring.

## Phase 6 — Automation and operations

- Event and alarm engine.
- Automation engine.
- Notifications.
- Audit and reporting.
- Backup, restore and update workflows.

## Phase 7 — Hardening and release

- Security review and penetration testing.
- Compatibility matrix.
- ARM64 and x86-64 validation.
- Performance and reliability testing.
- Release documentation.
