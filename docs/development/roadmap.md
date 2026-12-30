# Development Roadmap

This roadmap describes a proposed implementation order. It is not a release schedule.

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

## Phase 4 — Camera integration and media

- Reolink direct integration research and implementation.
- Stream lifecycle management.
- On-demand live view.
- Recording ingestion and playback.
- Camera microSD import.
- Retention and storage monitoring.

## Phase 5 — Smart-home integrations

- Tapo ecosystem integration by device category.
- X-Sense integration by verified model and interface.
- Normalized events and actions.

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
