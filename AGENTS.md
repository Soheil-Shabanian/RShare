# AGENTS.md

Instructions for AI coding agents working on RShare. Read this file first, then
`docs/AI_CONTEXT.md` (what is true about the project) and `docs/ARCHITECTURE.md`
(how it works). When docs and code disagree, **the code wins**; fix the docs.

## Project in one paragraph
RShare is a single-binary Rust CLI (`src/main.rs`, ~700 lines, crate `rshare`,
edition 2021, MSRV 1.85) that sends files and text between two devices on a LAN.
UDP beacons (port 60001) discover peers; a TLS 1.3 connection (TCP 60000, rustls
+ ring, self-signed certs, mutual auth) carries length-prefixed JSON frames and
raw file bytes. Trust is trust-on-first-use by SHA-256 certificate fingerprint.

## Commands
```bash
cargo build
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo run --release            # interactive; run on two devices to test end to end
cargo run --release -- --version
```
Always run `cargo test` and `cargo clippy` after changes. End-to-end checks need
two instances on different machines/ports-reachable hosts (see "Testing" below).

## Security invariants (never break these)
1. **No session before mutual verification.** `interactive_session` must only run
   after `verify_peer_mutually` returned `Ok` on that side. Both the connecting
   path (`connect_peer`) and the listening path (`main`, `MenuEvent::Incoming`)
   must go through it.
2. **Both users decide.** The session starts only if the local user accepted the
   peer fingerprint AND the peer sent `Verdict { accepted: true }`.
3. **Fail closed.** Rejection, any error, an unexpected frame, EOF or timeout
   during verification closes the connection. Never default to "accepted".
4. **Never weaken TLS.** The custom verifiers (`TrustOnFirstUseVerifier`,
   `TrustOnFirstUseClientVerifier`) intentionally skip chain validation because
   identity is pinned by fingerprint instead; they MUST keep verifying handshake
   signatures. Do not make them accept signatures unchecked, do not downgrade
   from TLS 1.3, do not add a "skip verification" flag.
5. **A changed fingerprint for a known peer is a hard error** (`check_trust`);
   never auto-update `trusted-peers.json`.
6. **Treat all received data as hostile**: filenames go through `safe_filename`,
   destinations through `unique_destination` (never overwrite), data is written
   to a `.rshare-*.part` temp file and renamed only after the SHA-256 matches.
7. No secrets in logs. Never commit `identity-key.pem` or user trust stores.

## Conventions
- Keep changes minimal; don't rewrite or reformat unrelated code.
- No `unwrap()`/`expect()` outside tests (the one startup `expect` for the crypto
  provider is the exception). Return `anyhow::Result` with `.context(..)`.
- Don't block the Tokio runtime (hashing in `sha256_file` is synchronous: known).
- Stdin is shared: there is one `StdinLines` created in `main`; pass `&mut lines`
  down, never create a second reader.
- Changing the wire format (`Frame`, TLS config, beacon fields) is a **protocol
  break**: bump the version in `Cargo.toml`/`Cargo.lock`, note it in
  `CHANGELOG.md`, and update `docs/ARCHITECTURE.md` and the README.
- New dependencies need a stated reason.
- Add a unit test for every new pure function (see `mod tests` in `main.rs`).

## Testing notes
- Unit tests cover filename safety, unique destinations, hashing, frame JSON.
- The handshake/verification path needs stdin and two peers, so it is tested
  manually: (a) both answer `y` -> session starts on both; (b) either answers
  `N` -> **both** sides close, neither gets a session; (c) one side never
  answers -> the other closes after 120 s; (d) change a peer's identity files ->
  "fingerprint changed" error.
- Two instances on one machine conflict on fixed ports 60000/60001; use two hosts
  or containers/VMs.

## Before you finish
Update `CHANGELOG.md` for user-visible or security changes, and keep
`docs/AI_CONTEXT.md` "Known issues" accurate. Do not push, tag, or merge unless
asked.
