# Security Policy

## Reporting a vulnerability

Please do not publish exploitable vulnerabilities, credentials, private camera streams or sensitive device information in public issues.

Report security concerns privately to the repository maintainers using the private vulnerability reporting feature on GitHub, if enabled. If it is unavailable, contact the maintainers through a private channel listed in the repository profile.

Include:

- A concise description and impact.
- Affected component and version/commit, if known.
- Reproduction steps or a proof of concept that does not expose third-party data.
- Any suggested mitigation.

Allow maintainers reasonable time to investigate and prepare a fix before public disclosure.

## Security priorities

NovoSecure is intended to manage security devices and potentially sensitive video. Security is therefore a core requirement.

The project should enforce:

- Authentication and role-based authorization.
- Secure session handling and protection against CSRF.
- Rate limiting for authentication and sensitive endpoints.
- TLS for remote access.
- Encryption of stored device credentials and sensitive configuration.
- No secrets or private media URLs in logs.
- Audit logging for security-relevant actions.
- Restricted database and internal service access.
- Signed update artifacts and integrity verification.
- Safe handling of untrusted discovery responses and device input.
- Secure, tested backup and restore procedures.

## Supported versions

A supported-version policy will be published once releases exist. Until then, assume that planning documents and experimental builds are not production-ready.
