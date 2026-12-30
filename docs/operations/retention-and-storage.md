# Retention and Storage Operations

## Default retention

The planned default retention period is 30 days.

## Retention behavior

- Retention applies to recordings managed by NovoSecure.
- Protected recordings are excluded from routine cleanup.
- A recording must not be deleted while it is actively being written, imported or verified.
- Cleanup failures must be visible in system health and logs.
- Users should be able to understand why a recording was retained or deleted.

## Storage monitoring

Monitor:

- Total and available capacity.
- Estimated daily recording growth.
- Current recording volume.
- Import queue size and failures.
- Files pending cleanup.
- Filesystem errors and inaccessible mounts.

## Capacity planning

For constant bitrate video, a useful rough estimate is:

`GB/day ≈ total bitrate in Mbit/s × 10.8`

Actual usage varies with codec, bitrate mode, frame rate, motion, audio, container overhead and filesystem behavior.
