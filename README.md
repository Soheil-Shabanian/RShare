<div align="center">
<img width="637" height="372" alt="Screenshot 2026-12-19 201928" src="https://github.com/user-attachments/assets/a410311f-90d4-40b9-8f1e-623f39d448d9" />

# RShare

**Fast, peer-to-peer file and text sharing over your local network.**

[![Rust](https://img.shields.io/badge/Rust-1.85%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Version](https://img.shields.io/badge/version-0.4.1-blue)](https://github.com/Soheil-Shabanian/RShare/releases/tag/v0.5.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

RShare is a lightweight terminal application for transferring files and text directly between devices on the same Wi-Fi or local network. It is written in Rust and uses automatic device discovery, with manual IP connection available when discovery is unavailable.

## Features

- **Peer-to-peer transfers** — send files and text directly between connected devices.
- **Automatic device discovery** — find RShare peers on the local network.
- **Manual connection** — connect using an IP address when automatic discovery is blocked.
- **Encrypted transport** — transfer sessions use TLS 1.3.
- **Certificate fingerprint verification** — verify a peer on first connection and detect a changed fingerprint on later connections.
- **Transfer progress** — view file-transfer progress, speed, and ETA.
- **Safe file handling** — received files are saved under the `RShare` download folder; existing files are not overwritten.
- **Interactive terminal UI** — simple colored menu and command prompt.


# Installation
<details><summery><strong>Windows, Linux and Termux</strong></summery>
  
## Windows
1. Just run ``rshare-windows-x86_64.exe`` and use it.

## Linux
1. Download the ``rshare_linux_arch_x86_64`` from the release.
2. Run this:

    ```shell
   ./rshare_linux_arch_x86_64
   ```

## Termux
1. Download the ``installer_termux.sh`` from the release assets.
2. Open the termux.
3. Go to the folder where the file was downloaded. For example:
   
   ```shell
   cd /storage/emulated/0/download/
   ```
   If you get an access error(Permission Denied), run this:
   
   ```shell
   termux-setup-storage
   ```
   
5. Then run this:
   ```shell
   bash installer_termux.sh
   ```
6. Now every time you want to run ``rshare``, just type:
    ```shell
   rshare
   ```

</details>

## Requirements

- Rust toolchain **1.85 or newer**.
- Cargo (included with Rust).
- Devices connected to the same reachable Wi-Fi/LAN for automatic discovery.

RShare can be built on platforms supported by its Rust dependencies. Network discovery and filesystem permissions may vary by operating system and network configuration.

## Build and run

Clone the repository:

```bash
git clone https://github.com/Soheil-Shabanian/RShare.git
cd RShare
```

Build an optimized release binary:

```bash
cargo build --release
```

Run from the project directory:

```bash
cargo run --release
```

Or run the compiled binary:

**Windows (PowerShell):**

```powershell
.\target\release\rshare.exe
```

**Linux / macOS / Termux:**

```bash
./target/release/rshare
```

Print the application version:

```bash
cargo run --release -- --version
```

## How to use

1. Start RShare on both devices.
2. Choose **Discover / list devices** to view detected peers.
3. Choose **Connect to discovered device** and select a peer, or use **Connect manually by IP**.
4. On the first connection, **both** devices display the other's SHA-256 certificate fingerprint. Compare it with the other device through a trusted channel and answer `y` only if it matches. The session starts only when both sides accept.
5. After connecting, use the session commands below.

### Session commands

| Command | Description |
| --- | --- |
| `t <message>` | Send a text message. |
| `f <file-path>` | Send a file from the local device. |
| `exit` | Close the current session. |

Example:

```text
$> t Hello from RShare
$> f "C:\\Users\\YourName\\Downloads\\notes.pdf"
$> exit
```

The receiving device displays incoming text and saves received files automatically.

## Network and firewall

RShare uses these default ports:

| Protocol | Port | Purpose |
| --- | ---: | --- |
| TCP | `60000` | Encrypted transfer sessions |
| UDP | `60001` | Device discovery and replies |

Allow these ports through the host firewall on the **Private / trusted network** profile when required. Both devices must be able to reach each other over the local network.

Some Wi-Fi access points and mobile hotspots enable client isolation or restrict broadcast traffic. In that case, automatic discovery may not work. Use **Connect manually by IP**; the target device must still be reachable on TCP port `60000`.

## Received files

Received files are placed in a folder named `RShare` inside the device's Downloads directory.

- **Windows / desktop:** the operating system's Downloads folder, under `RShare`.
- **Android:** `/storage/emulated/0/Download/RShare` (storage permission may be required, depending on the environment).

If a file with the same name already exists, RShare creates a new filename rather than overwriting it.

## Security notes

- The transfer connection uses **TLS 1.3**.
- On first connection, RShare displays the remote certificate's SHA-256 fingerprint. Verify it independently before trusting the device.
- A changed fingerprint for a previously trusted peer is treated as a security warning. Do not accept a replacement fingerprint unless you have verified the peer's identity.
- The trust list and local TLS identity are stored in the application's local data directory.
- Verification is mutual: both devices present a certificate, both users are asked to verify the other's fingerprint, and the session starts only if **both** accept. If either side answers "No", errors, or does not answer within 120 seconds, the connection is closed. Both devices must run RShare 0.5.0 or newer.
- RShare is intended for trusted local networks. Do not expose its listening port directly to the public internet.

## Troubleshooting

**No devices appear**

- Confirm both devices are running RShare and are on the same reachable network.
- Check that UDP `60001` is allowed by the firewall.
- Check whether the hotspot/router has client isolation enabled.
- Try connecting with the target device's IP address.

**Manual connection fails**

- Confirm the target IP address is correct.
- Confirm the target device is running RShare.
- Check that TCP `60000` is allowed and reachable.
- Make sure the devices are not separated by guest-network isolation, VLAN rules, or a VPN route.

**Fingerprint changed warning**

Stop and verify the device identity with the other person/device through a trusted channel. Do not bypass the warning unless the change is expected and verified.

## Development

Format the source:

```bash
cargo fmt
```

Run tests:

```bash
cargo test
```

Run Clippy:

```bash
cargo clippy --all-targets --all-features -- -D warnings
```

Contributions, bug reports, and feature suggestions are welcome. Please include your operating system, Rust version, steps to reproduce, and relevant terminal output when reporting a bug.

## License

RShare is distributed under the MIT License. See [LICENSE](LICENSE).

---

<div align="center">

Made with Rust 🦀

</div>
