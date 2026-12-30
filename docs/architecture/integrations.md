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

## Planned manufacturers

### Reolink

Prioritize direct camera connections where supported by the exact model and firmware. Potential interfaces include RTSP, ONVIF and vendor-specific APIs. Support for direct live view, continuous recording, event retrieval and microSD access must be checked separately.

Some battery, LTE or other models may restrict direct access. Do not promise universal hub-free operation.

### TP-Link Tapo

The integration target is the wider Tapo ecosystem, not cameras alone. Device categories to investigate include cameras, plugs, power strips, switches, buttons, dimmers, bulbs, LED strips, sensors, hubs, doorbells, locks and supported appliances.

Support depends on device generation, firmware, local protocol availability and account/cloud restrictions. Each category needs explicit validation.

### X-Sense

Investigate supported alarms, detectors and sensors individually. Do not assume local MQTT or another local protocol unless it is confirmed for the specific product.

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
