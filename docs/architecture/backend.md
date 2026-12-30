# Backend Architecture

## Runtime and API

The planned backend is written in Rust and uses Tokio for asynchronous tasks and Axum for HTTP/WebSocket endpoints. SQLx provides database access to PostgreSQL.

The API should be versioned and documented through an OpenAPI specification.

## Logical modules

- Core configuration and lifecycle
- Authentication and sessions
- Users, roles and permissions
- Device registry and capabilities
- Discovery and onboarding
- Manufacturer integrations
- Event ingestion and normalization
- Alarm rules
- Automation rules and execution
- Notifications
- Video and recording coordination
- Storage and retention
- Audit logging
- Health and diagnostics

## Database responsibilities

PostgreSQL stores structured application data, including users, roles, device metadata, normalized events, automation definitions, recording metadata, audit records and job state.

Large video files should be stored in a managed filesystem or configured storage volume rather than as ordinary database blobs. The database stores metadata, indexes, integrity information and references to media objects.

## Event processing

Important events should be persisted before downstream processing. Processing should be idempotent and retryable.

A recommended flow is:

1. Adapter receives a device event.
2. Adapter validates and normalizes the event.
3. Event is persisted with source, timestamp and deduplication identity.
4. Event consumers evaluate alarms, automations and notifications.
5. Processing status and failures are recorded.

A transactional outbox or equivalent durable mechanism should be considered to avoid losing work between database commits and asynchronous dispatch.

## Configuration and secrets

Non-secret configuration may use TOML. Device credentials and other secrets must be encrypted at rest using a dedicated secret-management design. Secrets must never be written to logs or returned to unauthorized API clients.

## Background tasks

Background workers should have explicit limits, cancellation behavior, retry policies and health reporting. A failed integration must not create an unbounded retry loop or exhaust system resources.
