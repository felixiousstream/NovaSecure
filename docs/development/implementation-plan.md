# Implementation Plan and Current-State Inventory

## Current assessment

NovoSecure is an early backend-and-dashboard prototype. Some platform
functions persist data and enforce authentication, but the currently visible
device controls and security events are not connected to physical devices.
The project is not ready to protect premises.

This assessment is based on the checked-in source and migrations, not on a
claim of compatibility with any particular device.

## Inventory

| Area | Implemented behavior | Not implemented or not verified |
|---|---|---|
| Backend | One Rust/Axum process, HTTP API, PostgreSQL access and startup migrations | Logical services and integration adapters are not yet separated from the large `src/main.rs` module |
| Database | Users, roles, sessions, device records/capabilities, settings, monitors, monitor controls, Tapo account metadata, rate-limit counters and security events are persisted | No durable device command queue, audit trail, notification queue, recording metadata or backup/restore flow |
| Authentication | Owner bootstrap, Argon2id password hashes, expiring/revocable sessions, secure cookies, CSRF checks and login throttling | No user-management API or enforced role/permission matrix; owner checks are not general RBAC |
| Monitors | Monitor metadata and PIN hashes persist; PIN validation is rate-limited | No monitor display client/connection, camera assignment or physical monitor control |
| Dashboard | Static HTML dashboard, setup/login forms, database status, device and monitor lists, event polling and browser-generated sounds | No WebSocket, playable video, durable room/scene management or confirmation from physical devices |
| Security events | API-created doorbell/alarm records, active-event polling, acknowledgement and expiry; browser plays local sounds | No Reolink or sensor event ingestion; API events do not prove a physical event occurred |
| Generic devices | Manual device registration and listing, including capability records | No common adapter contract or verified device state/action lifecycle |
| Tapo | Local discovery/import; encrypted account credential storage; on/off read and command/read-back code for P100, P105, P110, P115, P125 and TP10 | No Tapo hardware was available for this change; no cloud-account device import, event subscription, hub children or broad category support is claimed |
| Cameras/media | Architecture documentation describes the target behavior | No camera adapter, camera credential storage, RTSP ingest, media server, browser stream, event-to-monitor routing or stream timeout implementation |
| Alarm system | Security mode, event records and manual acknowledgement exist | No real sensor states, zones, exceptions, notification delivery or alarm worker |
| Operations | Development Docker Compose starts PostgreSQL; CI runs Rust formatting, tests and Clippy | Compose has no media service and is development-only; no production service, backup/restore, update/rollback or recovery workflow |

### Important behavior boundaries

- `POST /api/v1/security/events/doorbell` and
  `POST /api/v1/security/events/alarm` create application events. They are
  not connected to a camera, doorbell button or alarm sensor.
- The dashboard's doorbell and alarm sounds are generated in the browser. They
  are not sounds emitted by a monitor or another physical device.
- A monitor control's `enabled` value is persisted application state. It is
  not a confirmed actuator state and must not be presented as a completed
  physical switch operation.
- Tapo discovery uses a local network target and device credentials. The
  password is encrypted at rest; account email is metadata, not evidence that
  NovoSecure has imported the user's cloud-account device list.

## Protocol and library assessment

### Tapo

The current `tapo` Rust crate already provides local discovery and typed
handlers for multiple lights, strips, plugs, power strips, hubs, cameras and
some hub-connected sensors/thermostats. Its `DiscoveryResult` exposes a
device ID, model, nickname, address and detected handler category. Before
this change, the NovoSecure endpoint discarded most of that information;
the adapter now keeps stable identity, exact model/name, address and port.
It persists `switch.power` only for the explicit plug model allowlist and
provides a state read/command/read-back path for those models.

`python-kasa` is a useful implementation and compatibility reference. Its
documentation describes dynamic modules/features and both the older IOT and
newer SMART protocols; it covers many direct and hub-connected products.
It is a community Python library, not a TP-Link-supported SDK. Its own tested
device list calls out unsupported TPAP-encrypted firmware and notes that
S200B/S200D button-press events are not currently supported.

**Decision:** keep the primary Tapo adapter native Rust using the existing
`tapo` crate. Use `python-kasa`'s documented model/firmware list and
capability model as a reference and test target. Do not add a Python runtime
or bridge unless a required model/function is demonstrably missing from the
Rust adapter; if that happens, isolate the Python worker behind the Rust
adapter contract.

### Tuya MQTT

Tuya's official `tuya-iot-core-sdk` describes connecting developer-owned,
TuyaLink-provisioned products to Tuya IoT Core using product authorization
and device identity/secret material. That does not establish an MQTT
interface for existing Smart Life / Tuya retail products. Treat TuyaLink
MQTT, Tuya cloud OpenAPI, and any documented model-specific local protocol as
separate adapter modes. A retail device must not be advertised as MQTT
compatible unless it itself or its configured gateway is verified to expose
the TuyaLink MQTT path.

**Decision:** design a separately labeled TuyaLink MQTT adapter for
developer-provisioned devices only. Do not route generic Smart Life devices
through MQTT or invent broker/topic settings. A production adapter requires
documented connection/authorization parameters and a test device.

### X-Sense MQTT

No manufacturer-published evidence of a local MQTT broker for X-Sense
stations was found in the research performed. A current community
Home Assistant integration obtains a signed AWS IoT WebSocket URL and
subscribes to X-Sense cloud MQTT shadow/event topics; it describes periodic
cloud polling as a fallback. This is cloud-mediated, not local MQTT, and is
not an official X-Sense protocol guarantee.

**Decision:** keep local MQTT and any future X-Sense cloud adapter distinct.
Do not advertise SBS50 or another station as local-MQTT capable without
manufacturer documentation or a reproducible local-device test. Evaluate
the cloud route separately, including vendor account/session behavior,
secret handling, and service terms, before implementation.

### Reolink

Reolink implementation is deferred to the later protocol decision as
requested. Keep its future adapter boundary capable of composing ONVIF,
RTSP, CGI/HTTP and model-specific event sources. The Home Assistant Reolink
documentation, which says its integration is authorized by Reolink and built
with official resources, documents model-dependent RTSP/RTMP/FLV streams and
event paths including TCP push, ONVIF push/long-poll and polling. It also
lists the Video Doorbell PoE as a tested direct connection, but this is not
NovoSecure hardware validation. Official Reolink support pages attempted in
this environment returned HTTP 403.

## Concrete change list and sequence

1. **Shared device foundation:** create `src/integrations/` contracts for
   adapter lifecycle, discovered/imported devices, dynamic capabilities,
   typed status/actions, normalized events, explicit unsupported operations,
   and safe errors. Extend storage for adapter identity, parent/child
   relationships, dynamic properties, integration health and encrypted
   credentials. Never persist a capability solely because a product family
   commonly has it.
2. **Tapo first:** extract the existing local discovery into a native Rust
   adapter; retain stable device identity, exact model/name/address, and
   protocol-derived capabilities. Add a first real control slice with
   command acknowledgement followed by device state read-back. Then broaden
   category-by-category to energy, hubs/subdevices, cameras/events and other
   functions only where the Rust crate and exact model tests support them.
   Store credentials using authenticated encryption with an externally
   provisioned key; redact all diagnostics.
3. **Tuya second:** implement `TuyaLink MQTT` as an explicit developer-device
   mode only after validating official topic/auth details and a provisioned
   device. Keep `Tuya Cloud` on its own HTTPS/API path; do not mark cloud-only
   devices MQTT compatible. Add model function definitions from the device's
   reported data model rather than a universal Tuya feature list.
4. **X-Sense third:** first test each candidate station for a real local MQTT
   listener and publish/subscribe payloads without probing unrelated
   networks. If unavailable, decide on a separately labeled cloud adapter;
   never silently present AWS/cloud MQTT as local.
5. **Reolink architecture and later implementation:** define the adapter
   boundary now, but defer protocol selection and device behavior until the
   dedicated Reolink phase and exact model/firmware verification.
6. **Cross-cutting verification:** add protocol fixtures/mocks, timeout and
   reconnect tests, secret-redaction tests, and hardware test reports with
   exact model/firmware. Do not mark support based solely on discovery or an
   accepted command; verify reported state and event delivery.

### Current implementation step

`src/integrations/tapo.rs` now extracts stable identity, exact model,
nickname and network endpoint from discovery responses. Migrations
`0009_device_port.sql` and `0010_tapo_credentials_and_device_state.sql`
store the port, encrypted account credential envelope, account association
and confirmed properties. P100, P105, P110, P115, P125 and TP10 get a
`switch.power` capability and real local state-read/command/read-back
endpoints. This code has not been tested with a physical Tapo device; these
models remain Experimental, not Supported. The next steps are the shared
adapter contract and hardware verification before broadening model coverage.

## Verification sources

- [Home Assistant Reolink integration](https://www.home-assistant.io/integrations/reolink/)
- [python-kasa documentation](https://python-kasa.readthedocs.io/en/latest/)
- [python-kasa tested devices](https://python-kasa.readthedocs.io/en/latest/SUPPORTED.html)
- [python-kasa protocol and feature model](https://python-kasa.readthedocs.io/en/latest/topics.html)
- [Rust `tapo` crate API](https://docs.rs/tapo/0.13.0/tapo/api/discovery/enum.DiscoveryResult.html)
- [Tuya IoT Core SDK](https://github.com/tuya/tuya-iot-core-sdk)
- [X-Sense community MQTT helper](https://github.com/Jarnsen/ha-xsense-component_test/blob/main/custom_components/xsense/python_xsense/mqtt_helper.py) — cloud AWS IoT WebSocket evidence, not proof of local MQTT support.
- [Reolink AIO upstream](https://github.com/starkillerOG/reolink_aio) — a
  community implementation whose README states that it is officially
  authorized by Reolink and built with official resources; useful protocol
  evidence, not a NovoSecure dependency or universal compatibility guarantee.
- [MediaMTX RTSP camera sources](https://mediamtx.org/docs/publish/rtsp-cameras-and-servers)
- [MediaMTX WebRTC clients](https://mediamtx.org/docs/read/webrtc)
