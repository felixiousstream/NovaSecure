# System Architecture Overview

## Purpose

NovoSecure is a self-hosted platform that provides a unified interface for supported security and smart-home devices from multiple manufacturers.

The system is designed around a local-first model. The local installation owns device communication, event processing, permissions, automation and recording management. Optional cloud services may extend remote access, notifications or backup, but must not be required for core local operation.

## High-level components

1. **Web application** — dashboard and feature-specific user interfaces.
2. **API layer** — authenticated HTTP API and real-time WebSocket communication.
3. **Core services** — users, permissions, configuration, audit and system health.
4. **Device manager** — device registry, capabilities, status and lifecycle.
5. **Discovery service** — controlled discovery and manual device registration.
6. **Integration adapters** — manufacturer-specific protocols and behavior.
7. **Event engine** — normalized, durable device events.
8. **Alarm and automation engines** — rules, conditions and actions.
9. **Notification service** — user-configured notification delivery.
10. **Video services** — stream management, recording, playback and SD import.
11. **Storage manager** — retention, capacity monitoring and cleanup.

## Architectural principles

- Local-first: local operation must not depend on a vendor cloud.
- Capability-driven: features are exposed according to what a device actually supports.
- Adapter isolation: vendor-specific behavior must not leak into the shared domain model.
- Least privilege: users and services receive only the permissions they need.
- Durable events: important events must survive service restarts and transient failures.
- Observable operation: health, failures and security-relevant actions must be traceable without logging secrets.
- Graceful degradation: loss of cloud access or one integration should not disable unrelated local functions.

## Proposed technology direction

- Backend: Rust, Tokio, Axum and SQLx.
- Database: PostgreSQL.
- Frontend: React, TypeScript, Vite and Tailwind CSS.
- API: HTTPS/JSON with WebSocket updates.
- Media: MediaMTX as a possible media component; FFmpeg or GStreamer only where media processing is required.
- Deployment: Linux on ARM64 and x86-64, using a standalone installation and a YunoHost-compatible reverse-proxy deployment.

These choices are architectural direction and may be refined during implementation.

## Service boundaries

The backend should be logically modular even if the first release runs as one deployable service. Avoid premature microservice complexity. Components should communicate through explicit interfaces and durable event contracts.

## Failure handling

- Retry transient device and network failures with bounded backoff.
- Mark unavailable devices without blocking unrelated devices.
- Persist important events before acknowledging successful processing.
- Use idempotency keys for operations that may be retried.
- Expose degraded states in the UI.
- Never silently report a recording or import as successful when the media was not verified.
