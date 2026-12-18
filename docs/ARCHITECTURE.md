
# RShare - Architecture

## 1. Overview

RShare is a cross-platform peer-to-peer file sharing
application built with Rust.

Its primary purpose is to enable secure and direct
communication between devices on the same local network.

No central server is required for local transfers.

## 2. Supported Platforms

- Windows
- Linux
- Android (Termux)

## 3. Technology Stack

| Component | Technology |
|---|---|
| Language | Rust |
| Async Runtime | Tokio |
| Transport | TCP |
| Encryption | TLS 1.3 |
| TLS Library | rustls |
| Device Discovery | UDP |
| Integrity Check | SHA-256 |
| Interface | Terminal CLI |

## 4. High-Level Architecture

The application consists of the following logical components:

1. CLI / User Interface
2. Device Discovery
3. Connection Management
4. Secure Communication
5. File Transfer
6. Text Transfer
7. Integrity Verification

## 5. Device Discovery

RShare uses UDP-based discovery to find other devices
on the local network.

Discovery should support:
- Local network discovery
- Directed broadcast
- Unicast communication
- Networks created by mobile hotspots
- Manual IP and port connection as fallback

Discovery must work independently of the TCP
file transfer connection.

## 6. Connection Management

TCP is used for reliable communication between devices.

The application should support:
- Incoming connections
- Outgoing connections
- Multiple device handling
- Connection state management
- Graceful disconnection
- Proper task cancellation

## 7. Secure Communication

RShare uses TLS 1.3 through rustls.

The secure communication layer provides:
- Encrypted communication
- Peer certificate fingerprint
- Connection identity verification

Fingerprint verification is used to identify the
remote peer.

## 8. Data Transfer

RShare supports:
- File transfer
- Text transfer

File transfer should:
- Support binary files
- Handle large files efficiently
- Avoid loading entire files into memory
- Detect incomplete transfers
- Verify file integrity

## 9. Integrity Verification

SHA-256 is used to calculate file fingerprints.

The receiver should verify the received file against
the expected hash.

A transfer must not be considered successful if
integrity verification fails.

## 10. CLI Interface

The terminal interface provides:
- Device discovery
- Manual connection
- File transfer
- Text transfer
- Connection status
- Graceful exit

The CLI should remain consistent across supported
platforms where possible.

## 11. Cross-Platform Considerations

Platform-specific differences should be handled
without duplicating the core networking logic.

Special attention is required for:
- Android networking
- Termux environment
- UDP broadcast permissions and behavior
- Different filesystem conventions
- Platform-specific build targets

## 12. Design Principles

- Peer-to-peer architecture
- No mandatory central server
- Asynchronous networking
- Modular design
- Secure communication
- Cross-platform compatibility
- Minimal external dependencies

## 13. Implementation Notes

This document describes the intended logical architecture.

For exact module names, function responsibilities,
and implementation details, always inspect the actual
source code.

Do not assume that a planned feature is already implemented.
