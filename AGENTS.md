
# AGENTS.md

# RShare - AI Development Guidelines

## 1. Project Overview

RShare is a cross-platform peer-to-peer file sharing
application written in Rust.

The application is designed to transfer files and text
between devices over a local network (LAN / Wi-Fi).

Target platforms:
- Windows
- Linux
- Android (Termux)

## 2. Core Technologies

- Rust
- Tokio (Asynchronous Runtime)
- TCP (Data Transport)
- TLS 1.3
- rustls
- SHA-256 (File Integrity Verification)
- UDP (Device Discovery)

## 3. Development Principles

- Follow Rust best practices.
- Prefer clean, modular and maintainable code.
- Use asynchronous programming where appropriate.
- Avoid unnecessary dependencies.
- Avoid unnecessary code duplication.
- Keep platform-specific code isolated.
- Preserve backward compatibility unless explicitly requested.

## 4. Architecture Rules

- Keep networking logic separate from the CLI.
- Keep file transfer logic modular.
- Separate device discovery from data transport.
- Handle network errors explicitly.
- Avoid blocking operations inside async tasks.
- Manage Tokio tasks and their cancellation correctly.

## 5. Security Rules

- Never disable TLS verification to fix connection issues.
- Never hardcode credentials, private keys or secrets.
- Validate received data.
- Verify file integrity using SHA-256.
- Do not expose sensitive information in logs.

## 6. Cross-Platform Compatibility

- Avoid platform-specific assumptions.
- Check Windows, Linux and Android compatibility.
- Consider Android/Termux networking limitations.
- Keep build instructions platform-aware.

## 7. Coding Rules

- Use meaningful variable and function names.
- Prefer small and focused functions.
- Handle Result and Option explicitly.
- Avoid unnecessary unwrap() and expect().
- Document complex networking logic.
- Add tests for new functionality.

## 8. Git Workflow

- Never modify main directly.
- Use feature branches.
- Keep commits small and descriptive.
- Review changes before committing.
- Do not overwrite unrelated user changes.
- Do not push or merge without authorization.

## 9. Task Workflow

For every development task:

1. Inspect relevant source files.
2. Understand existing implementation.
3. Identify affected modules.
4. Propose a short implementation plan.
5. Make minimal necessary changes.
6. Run relevant tests and checks.
7. Review the final diff.
8. Update documentation when necessary.

## 10. Important Restrictions

- Do not rewrite the entire application for a small fix.
- Do not introduce new dependencies without justification.
- Do not assume a feature works without testing it.
- Do not change the public CLI interface unnecessarily.
- Ask before making breaking architectural changes.
