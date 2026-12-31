# Video and Recording Architecture

## Operating modes

### Continuous recording

For compatible mains-powered cameras and devices that expose a suitable continuous stream, NovoSecure may ingest and store video continuously.

Recording ingestion is not the same as displaying video. The server may receive and store a stream without decoding, rendering or transcoding it for a user interface.

### Event-based recording

For compatible battery-powered cameras, doorbells and other event-driven devices, recording is triggered by device events or retrieved clips. The available behavior depends on the device's wake/sleep model and exposed interfaces.

A sleeping camera cannot provide historical frames that it never recorded or retained. Pre-event footage is only available when the camera or an active server-side buffer actually captured it.

### On-demand live view

A live session is established only when an authenticated user opens a camera view. When the view is closed, the live session should be stopped after a short configurable grace period.

### Doorbell display

A doorbell event requests a monitor display for 30 seconds and plays a
non-intrusive chime in the active dashboard. The event contract carries the
source device so a compatible camera stream can be selected. The actual
browser video transport remains dependent on a tested camera/media adapter;
an event notification alone does not provide a playable stream.

## Stream and media handling

- Prefer storing the original camera stream without transcoding.
- Do not decode or transcode unless required for browser compatibility, playback, export or another explicit feature.
- WebRTC is the preferred direction for interactive live viewing.
- HLS or another browser-compatible format may be used for playback/fallback.
- RTSP is a camera/server protocol and is not natively playable by most browsers.
- Media services must enforce authentication and authorization; internal stream endpoints must not be publicly exposed.

## MicroSD import

NovoSecure should provide a dedicated import subsystem for recordings stored on supported camera microSD cards.

Planned import strategies:

- Import event recordings as soon as they are discoverable.
- Periodically synchronize other available recordings.
- Allow manual import and recovery scans.
- Track the origin of each recording.
- Detect duplicates using device identifiers, timestamps, file metadata and, where appropriate, content hashes.

Possible recording source labels:

- `local_continuous`
- `local_event`
- `camera_sd`
- `cloud_import`
- `manual`

There is no assumption of a universal open microSD API. Access is model- and firmware-dependent. Some manufacturers restrict playback/download to their apps or proprietary interfaces. Compatibility must be verified per model.

## Retention and storage

The default retention target is 30 days. Retention must be configurable in implementation and should support protected recordings that are excluded from automatic deletion.

The storage manager should:

- Estimate and report expected storage consumption.
- Monitor free space.
- Apply retention safely.
- Avoid deleting files while they are being written or imported.
- Report failed cleanup operations.
- Support storage paths on configured local volumes.
- Provide integrity checks and recovery behavior.

## Capacity estimate

Approximate uncompressed-overhead-free storage for constant bitrate streams:

`GB per day ≈ bitrate in Mbit/s × 10.8`

For example, four cameras at 4 Mbit/s each require approximately 172.8 GB per day, or about 5.18 TB for 30 days, before filesystem and metadata overhead.

## Important limitations

Battery cameras may only provide event clips, may sleep between events, or may require proprietary cloud/app access. NovoSecure must not imply that every camera supports 24/7 recording, direct streaming or direct SD retrieval.

In the current implementation, there is no camera adapter or media service:
the dashboard cannot display a camera stream, and an API-created doorbell
event does not establish a stream. The documented 30-second doorbell behavior
is a target, not a working media feature.
