# Device Integration Architecture

## Shared device model

Manufacturer adapters translate vendor-specific devices and protocols into a shared NovoSecure device model.

A device should expose:

- Stable internal identifier
- Manufacturer and model
- Firmware version, when available
- Device category
- Connection and availability state
- Supported capabilities
- Current state, where available
- Supported actions
- Event sources
- Diagnostic information with secrets removed

## Capability-driven behavior

The UI and automation engine must query device capabilities rather than assume that all devices in a category behave identically.

Examples include:

- `camera.live_view`
- `camera.continuous_recording`
- `camera.event_recording`
- `camera.sd_playback`
- `camera.sd_download`
- `sensor.temperature`
- `sensor.contact`
- `switch.power`
- `light.brightness`
- `light.color`
- `lock.lock`
- `doorbell.event`

These are illustrative capability identifiers, not a finalized API contract.

## Adapter responsibilities

Each adapter is responsible for:

- Discovery or manual onboarding where supported.
- Authentication and credential handling.
- Capability detection.
- State polling or event subscription.
- Action execution.
- Error classification and retry guidance.
- Mapping vendor events to normalized events.
- Reporting model and firmware limitations.

Adapters must not bypass the shared authorization layer.

## Manufacturer strategy

### Reolink

Implementation is intentionally deferred until the Reolink protocol
decision. Keep the future adapter composable across ONVIF, RTSP, CGI/HTTP and
verified event sources. Prioritize direct camera connections only where the
exact model and firmware support them. Support for live view, continuous
recording, event retrieval, PTZ, two-way audio and microSD access must be
checked separately.

Some battery, LTE or other models may restrict direct access. Do not promise universal hub-free operation.

### TP-Link Tapo

Use the native Rust `tapo` crate as the initial implementation path and
`python-kasa` as a compatibility and capability-model reference. The latter
is a community Python library, not a TP-Link-supported SDK. An isolated
Python worker is a fallback only if a required model/function is unavailable
in the Rust adapter; it must not become a second source of truth.

The initial implemented slice covers local discovery/import and on/off
command/state read-back for P100, P105, P110, P115, P125 and TP10. This
allowlist is experimental and has not been hardware-tested; no Tapo event
subscription or hub-subdevice support is implemented yet. Expand by observed
capabilities to plugs, strips, switches,
lighting, cameras, doorbells/chimes, hubs and subdevices, energy, sensors,
buttons, thermostats and vacuums. Support depends on exact model, hardware
revision, firmware, authentication and local protocol. A device should only
expose functions observed in its authenticated response or covered by an
explicitly validated model/function mapping and implemented by the adapter.

### Tuya / Smart Life

Treat Tuya compatibility as device- and protocol-specific rather than one
universal adapter. Investigate supported devices through:

- A documented local protocol, where the model exposes one and the required
  local credentials are provisioned by the user.
- An explicitly configured Tuya IoT cloud project/account integration, where
  the user's region, project permissions and device linkage support the needed
  operations.

Do not assume that every Smart Life-branded device is accessible through the
same Tuya account, cloud region, local protocol or capability set. Keep
cloud-only capabilities identifiable, explain when internet access is
required, and never ask users to paste account passwords into logs or
diagnostic output. Validate state reporting, each control action and event
delivery per exact model and firmware before advertising support.

TuyaLink MQTT is a separate mode for developer-provisioned products with
Tuya IoT Core authorization. It is not a generic MQTT interface for existing
Smart Life retail devices. Do not mark a Tuya cloud/API device MQTT-compatible
unless its own product/gateway is verified to expose that MQTT protocol.

### X-Sense

Investigate station models individually. No manufacturer-published evidence
of a local MQTT broker has been established. A community integration uses
signed AWS IoT WebSocket URLs and cloud shadow/event topics; that is a
separate cloud path, not local MQTT. Keep any later cloud adapter separate,
and do not claim local MQTT without a reproducible local-device test.

### Telekom Speedport Smart 4 R

Treat the router integration as infrastructure monitoring, not general router
administration. First investigate documented local interfaces for read-only
router availability and connected-device inventory. Keep it opt-in and
user-configured; do not collect Wi-Fi credentials, alter network settings or
invoke undocumented endpoints. Record which identifiers are stable and
available before associating router clients with NovoSecure devices.

### Google TV and Philips televisions

Implement a shared Android TV Remote adapter only for devices that expose a
compatible local remote service and complete explicit user pairing. The
adapter may expose only the actions and state actually reported by that
device. Never ask for a Google account password.

Philips models running Android TV or Google TV may use that adapter after
model-specific testing. Philips models running Titan OS, SAPHI or other
platforms need independent protocol research and compatibility evidence;
they must not be presented as supported merely because they are Philips TVs.

## Compatibility evidence

Every compatibility claim should be backed by a reproducible test and recorded in the compatibility matrix. Distinguish between:

- Detected
- Read-only
- Controllable
- Event-capable
- Live-view capable
- Recording-capable
- SD-import capable
- Tested with current firmware

A device may support some capabilities and not others.
