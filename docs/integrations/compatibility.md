# Device Compatibility Policy

NovoSecure compatibility is evaluated per exact model and, where relevant, hardware revision and firmware version.

## Status definitions

| Status | Meaning |
|---|---|
| Planned | Integration work is intended but not implemented |
| Investigating | Protocol or capability research is in progress |
| Experimental | Basic support exists but has limited testing |
| Partial | Some capabilities work; limitations are documented |
| Supported | Tested capabilities work reliably in the documented environment |
| Unsupported | No usable integration path is currently available |

## Capability matrix template

| Manufacturer | Model | Firmware | Discovery | State | Control | Events | Live view | Recording | SD import | Status |
|---|---|---|---|---|---|---|---|---|---|---|
| Reolink | Exact model not supplied | — | — | — | — | — | — | — | — | Investigating |
| TP-Link Tapo | Exact unit not supplied | — | Local discovery/import | Actual state read for six models | On/off command/read-back code for P100, P105, P110, P115, P125, TP10 | — | — | — | — | Experimental; no hardware-tested model |
| TuyaLink | No provisioned device supplied | — | — | — | — | — | N/A | N/A | N/A | Investigating |
| Tuya / Smart Life retail | Exact product not supplied | — | — | — | — | — | N/A | N/A | N/A | Planned; MQTT not assumed |
| X-Sense | Exact station not supplied | — | — | — | — | — | N/A | N/A | N/A | Investigating |

## Network and television integration targets

These are requested targets, not verified compatibility claims. No hardware
has yet been tested; these entries reflect protocol/code status, not
hardware compatibility.

| Manufacturer / platform | Exact target | Initial capability target | Status | Important boundary |
|---|---|---|---|---|
| Telekom | Speedport Smart 4 R | Read router availability and connected-device inventory using a documented local interface, if available | Planned | No router setting changes, reboot, Wi-Fi credential access or undocumented endpoints |
| Google TV | Google TV devices and televisions exposing Android TV Remote Service | User-paired discovery, power/status and supported remote controls | Planned | Pairing and available actions depend on device software; no account-password collection |
| Philips | Philips Android TV / Google TV models | Reuse the Android TV adapter where the model exposes the compatible service | Planned | Verify exact model and software version |
| Philips | Philips Titan OS / SAPHI models | Investigate a separate local interface per exact model | Investigating | Do not assume compatibility with Android TV APIs |
| Tuya / Smart Life | Exact product, firmware, protocol and cloud region to be recorded | Discover, read state, control and events only where each capability is verified | Planned | Local protocol and cloud-linked devices are separate compatibility paths; no universal support claim |

“Philips TV” and “Google TV” are not one uniform protocol family. A Philips
television may use Android TV/Google TV, Titan OS, SAPHI or another platform;
the model identifier and software version determine the integration path.
Likewise, Speedport support must be limited to documented, user-authorized
local interfaces. A router is infrastructure, so NovoSecure should begin
read-only and never change network settings implicitly.

Before any target can be marked Supported, test discovery, pairing or
authentication, available controls, behavior after restart, local-network
loss, and the exact device/software combination. Record unsupported
capabilities separately rather than marking an entire product family
compatible.

For Tuya reports, include whether the device used a local protocol or a Tuya
IoT cloud project, the cloud region and project/device linkage where relevant,
and which datapoints/actions were tested. Never include account passwords,
local device keys, access tokens or secret project credentials in reports.

## Testing requirements

A compatibility report should include:

- Exact product name and model identifier.
- Hardware revision, if available.
- Firmware version and test date.
- Network connection type.
- Whether a hub, NVR or cloud account is required.
- Exact platform/OS and protocol used for routers and televisions.
- Tested capabilities and known limitations.
- Relevant logs with credentials and personal information removed.

Do not infer compatibility from a similar model name.

Reolink protocol research has identified model-dependent RTSP/RTMP/FLV stream
options and event paths including TCP push, ONVIF and polling in the
Reolink integration documentation maintained by Home Assistant. This is not
evidence that a NovoSecure adapter exists or that an unspecified camera is
compatible. The exact model and firmware remain unknown; see the
[implementation plan](../development/implementation-plan.md).

`python-kasa` documents dynamic device modules/features and lists tested
models by hardware and firmware. It also documents unsupported TPAP-encrypted
firmware and that S200B/S200D button-press events are not currently exposed.
NovoSecure uses this as reference evidence only; it does not mean every
listed model or function has been tested here. TuyaLink MQTT is limited to
developer-provisioned products; ordinary Tuya/Smart Life cloud reachability
does not imply MQTT compatibility. X-Sense community cloud MQTT evidence is
not evidence of a local MQTT broker.
