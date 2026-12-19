# Changelog

All notable changes to RShare are documented here.

## [0.5.0] - 2026-12-19

### Security
- Fixed: fingerprint verification was one-sided. Only the connecting device was
  asked to verify; the listening device never verified the connector, and the
  session started on the listener as soon as the TLS handshake finished. A "Yes"
  on one device therefore established the connection even if the other device
  answered "No" (or was never asked).
- Both devices now present their identity certificate (mutual TLS), each verifies
  the other's fingerprint, and the two decisions are exchanged (`verdict` frame)
  before any session starts. A rejection, error, or 120 s timeout on either side
  closes the connection.

### Changed
- **Protocol break:** 0.5.0 requires client certificates, so 0.4.x and 0.5.0
  devices cannot connect to each other. Update both devices.
- Existing `trusted-peers.json` entries still apply; devices connecting *to* you
  are keyed by IP address.

## [0.4.0] - 2026-12-18

### Added
- Improved local-network device discovery and peer replies.
- Manual connection by IP address.
- Colored terminal menu and command prompt.
- Coordinated session shutdown with `exit`.

### Fixed
- One-way device discovery and connection handling issues.
- Session behavior that could prevent a device from accepting another connection.

### Verified
- File transfer.
- Text transfer.
- Certificate fingerprint verification.
