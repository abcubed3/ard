# Security Policy

## Supported Versions

Security fixes are backported to the active `v0.1.x` line.

| Module | Import Path | Supported Series | Status |
| --- | --- | --- | --- |
| `ard` | `ard.abcubed3.dev` | `v0.1.x` | :white_check_mark: |

## Security Boundaries

- **SSRF protection (`safehttp.go`)**: Dial-time IP validation blocks loopback, private, link-local, unspecified, multicast, CGNAT, and metadata endpoints across redirects unless callers explicitly opt in (`AllowLoopback`, `AllowPrivate`).
- **Cryptographic verification (`jws.go`, `signing.go`, `trust_verifier.go`)**: Enforces ECDSA P-256 (`ES256`), exact case-sensitive `signature.signer == contributor` equality, exact lowercase ASCII A-label domain authority binding (§4.5.1), and expiry checks.
- **Federation isolation (`federation.go`)**: Forwards only a strictly validated W3C `traceparent` header to peer registries (stripping `tracestate`, `baggage`, `Authorization`, and cookies) and forces outbound `federation: "none"` to prevent transitive loops.
- **Watch webhook integrity (`watch.go`)**: Signs canonicalized watch payloads with optional ES256 JWS and constant-time verified HMAC-SHA256.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories:

https://github.com/abcubed3/ard/security/advisories/new

Do not open public issues with exploit details or active proof-of-concept payloads. Include the affected version, Go toolchain version, minimal reproduction steps, and expected impact.
