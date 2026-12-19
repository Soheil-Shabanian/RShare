# AI Context: RShare

Facts for an AI model analyzing this repository. Verified against the source at
version 0.5.0 (`src/main.rs`). If something here conflicts with the code, trust the code.

## What it is
Terminal app for sending **files and text** directly between devices on the same
LAN. No server, no accounts. Interactive menu + session prompt; no CLI flags
except `--version` / `-V`.

## Repository map
| Path | Purpose |
|---|---|
| `src/main.rs` | The entire application and its unit tests |
| `Cargo.toml` / `Cargo.lock` | Crate `rshare` 0.5.0, edition 2021, MSRV 1.85, release profile: LTO, `panic = "abort"`, stripped |
| `README.md` | User docs: build, usage, ports, security notes |
| `CHANGELOG.md` | Release notes (security fixes are listed explicitly) |
| `AGENTS.md` | Rules for coding agents |
| `docs/ARCHITECTURE.md` | Code-level design and protocol |

## Stack
Rust, Tokio (`full`), `tokio-rustls` 0.23-series with `rustls` 0.23 + `ring`,
`rcgen` (self-signed cert), `rustls-pemfile`, `serde`/`serde_json`, `sha2`+`hex`,
`indicatif` (progress bars), `hostname`, `dirs`, `rand` 0.8, `if-addrs`, `anyhow`.
Dev: `tempfile`.

## Fixed constants
TCP `60000`, UDP discovery `60001`, chunk size 256 KiB, max control frame 1 MiB,
`APP_ID = "rshare-v1"`, verification timeout 120 s, beacon every 2 s, peers
expire after 15 s (listed only if seen < 12 s ago).

## On-disk state
- App data dir (`dirs::data_local_dir()/RShare`): `identity-cert.pem`,
  `identity-key.pem` (generated on first run, self-signed for `localhost`,
  reused as both server and client identity), `trusted-peers.json`
  (`{ "fingerprints": { peer_key: sha256_hex } }`).
- Received files: `Downloads/RShare` (Android: `/storage/emulated/0/Download/RShare`).

## Security model in short
TLS 1.3 with **mutual** self-signed certificates. No CA: each side pins the
other's certificate SHA-256 fingerprint (trust on first use, user confirms `y/N`
by comparing fingerprints out of band). Both users must accept, and the two
decisions are exchanged as `verdict` frames before a session starts.

## History worth knowing
Before 0.5.0 verification was one-sided: only the connecting side prompted; the
listener used `with_no_client_auth()`, never saw the client's fingerprint, and
started the session right after the TLS handshake. So "Yes" on one device
connected even if the other said "No". Fixed in 0.5.0 (mutual TLS +
`verify_peer_mutually`). 0.4.x and 0.5.0 are not wire-compatible.

## Known limitations / open issues
- Trust keys: connecting via discovery uses `"<hostname> (v<version>)"`, so a peer
  upgrade changes the key and re-prompts; manual connect and incoming
  connections use the IP address (unstable under DHCP; a changed IP re-prompts,
  an IP reused by another device triggers the "fingerprint changed" error).
- Incoming TLS connections wait in a channel (capacity 8) until the user is back
  at the main menu; they have no idle timeout before verification.
- Discovery beacons are unauthenticated and unencrypted (names/IPs are spoofable;
  safe only because identity is checked by fingerprint afterwards).
- Sender gets no acknowledgement: a receiver-side SHA-256 mismatch only drops
  the file locally (`continue`), the sender still prints "File sent".
- No limit on incoming file size, no disk-space check, no transfer resume, no
  directories, one file at a time per session; `Ping` and `FileEnd` are no-ops.
- `sha256_file` is blocking I/O inside async code (runs before send).
- Single ~700-line file; Android/Termux, hotspot discovery and multi-network
  behaviour are untested/unverified per the maintainer.

## Suggested next work (not implemented)
Split `main.rs` into modules (`tls`, `discovery`, `protocol`, `session`, `ui`);
key trust by fingerprint + a stable device ID in a hello frame; per-file ack with
hash result; size limits; integration tests using `tokio::io::duplex`.
