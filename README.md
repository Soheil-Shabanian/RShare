# RShare

Secure peer-to-peer file and text transfer over a local network.

## Version

`0.3.0` (Semantic Versioning)

## Build

```bash
cargo build --release
```

Show the version:

```bash
cargo run --release -- --version
```

## Run

```bash
cargo run --release
```

Keep RShare running on both devices. Both devices should be on the same LAN/Wi-Fi.

## Network ports

- TCP `60000`: secure transfer sessions
- UDP `60001`: device discovery broadcasts and one-shot unicast discovery replies

Allow these ports through the host firewall on trusted private networks. Wi-Fi client/AP isolation, guest Wi-Fi, VPN routing, and network firewall policies can prevent discovery or direct connections. In those cases, use **Connect manually by IP**; manual connection still requires the TCP port to be reachable.

## Manual connection

Choose menu option `3`, then enter either:

- `192.168.1.25` (uses TCP port 60000)
- `192.168.1.25:60000` (custom port)

The first connection to a device requires out-of-band verification of its TLS certificate SHA-256 fingerprint.

## Android / Termux

Build and run from Termux's private home directory, not shared storage such as `/storage/emulated/0/Download`, because Android commonly prevents executing build artifacts from shared storage.

```bash
mkdir -p ~/projects
cd ~/projects
# copy/extract the project here
cargo build --release
```

## Version 0.3.0 changes

- Remote disconnect is detected while waiting for shell input; entering `exit` sends a disconnect frame to the other device.
- Shell and menu prompts use colored `RShare $>` / `$>` indicators.
- Discovery sends from each active IPv4 interface and replies directly to peers, improving discovery on mobile hotspots and asymmetric broadcast networks.
