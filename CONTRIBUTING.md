# Contributing to NovoSecure

Thank you for your interest in NovoSecure.

The project is currently in the specification and planning phase. Contributions should be discussed before substantial implementation work begins so that interfaces and architecture remain consistent.

## Before contributing

1. Read the project overview and relevant architecture documents.
2. Search existing issues and discussions.
3. For significant changes, open an issue describing the problem and proposed approach.
4. Do not commit credentials, private camera URLs, access tokens, personal data or real network configuration.

## Contribution expectations

- Prefer small, focused, reviewable changes.
- Document assumptions and model/firmware limitations.
- Keep manufacturer-specific behavior inside the relevant integration adapter.
- Avoid claiming compatibility without reproducible testing.
- Include tests for behavior changes once implementation begins.
- Treat device discovery and manufacturer responses as untrusted input.
- Do not silently weaken authentication, authorization, TLS or logging protections.

## Pull requests

A pull request should include:

- A concise description of the change.
- Motivation and relevant issue reference.
- Compatibility impact.
- Security and privacy impact.
- Test evidence, or a clear explanation why tests are not yet possible.
- Documentation updates where applicable.

## Hardware and integration reports

When reporting device behavior, include the manufacturer, exact model, hardware revision if known, firmware version, connection type and the interface used. Remove serial numbers, account identifiers, public IP addresses and other secrets.

## Code style

Language-specific formatting, linting and testing rules will be added when the implementation toolchain is established. Until then, do not introduce arbitrary project-wide conventions without discussion.
