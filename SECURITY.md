# Security policy

## Supported versions

Security fixes are applied to the current `1.x` release line. Users should upgrade to the newest published release when one becomes available.

## Reporting a vulnerability

Do not open a public issue for an unpatched vulnerability. Report it through the repository's private GitHub security advisory flow when available. If private reporting is not enabled yet, open a minimal public issue that asks for a private contact channel and withhold technical details until a maintainer responds.

Include the affected version, Python version, operating system, a minimal reproducer, and the security impact. Do not include secrets or private payloads.

## Scope

In scope:

- Strict JSON parser differentials and duplicate-key smuggling behavior
- Prototype-pollution key handling for downstream JavaScript consumers
- Resource-limit bypasses in parsing, canonicalization, JSON Pointer, or JSON Merge Patch
- Malformed UTF-8, byte order mark, Unicode surrogate, numeric overflow, and unsafe integer handling
- CLI file handling and terminal output safety
- Incorrect fail-closed behavior in documented security controls

Out of scope:

- Business-rule validation of application payloads
- Denial of service from input that the host application has already allocated without any outer transport limit
- Vulnerabilities in downstream applications that bypass this library or explicitly opt into weaker policies

## Disclosure

Maintainers will investigate, reproduce, patch, add regression tests, and publish coordinated disclosure when appropriate.
