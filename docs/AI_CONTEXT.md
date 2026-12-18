
# RShare - AI Context

## 1. Project Identity

Name: RShare
Language: Rust
Type: Peer-to-Peer File Sharing
Architecture: Asynchronous
Repository: GitHub

## 2. Current Project Status

Current version: 0.4.0
Primary branch: main

The application is under active development.

The main functionality includes:
- Device discovery
- Manual IP connection
- Secure device communication
- File transfer
- Text transfer
- SHA-256 integrity verification

## 3. Implemented Features

Based on the latest reported tests:

- File transfer
- Text transfer
- TLS fingerprint display
- Manual device connection
- Device discovery improvements
- Connection handling improvements
- Coordinated exit handling
- Improved terminal interface

## 4. Target Platforms

- Windows
- Linux
- Android (Termux)

Windows and Linux are development targets.

Android build compatibility still requires attention
and verification.

## 5. Current Technical Stack

- Rust
- Tokio
- TCP
- UDP
- TLS 1.3
- rustls
- SHA-256

## 6. Known Issues / Pending Work

- Verify Android build and runtime compatibility.
- Test discovery on different Wi-Fi networks.
- Test discovery when using mobile hotspots.
- Verify stable multi-device communication.
- Improve cross-platform distribution.
- Verify clean builds on all target platforms.

## 7. Development Priorities

Priority 1:
Cross-platform stability.

Priority 2:
Reliable device discovery and connection management.

Priority 3:
Secure and reliable file transfer.

Priority 4:
Easy distribution and installation.

## 8. Development Rules

- Preserve the existing architecture.
- Avoid unnecessary rewrites.
- Do not break working transfer functionality.
- Test changes on affected platforms.
- Update this document after significant changes.

## 9. Last Updated

Date: 2026-12-18

Note:
This context is a development snapshot, not a complete
description of the source code.

Always inspect the current GitHub repository before
making implementation decisions.
