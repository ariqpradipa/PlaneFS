# Security Policy

Security and cryptographic integrity are foundational design requirements of **PlaneFS**.

---

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using one of the following channels:
1. **GitHub Security Advisories:** Navigate to the repository's **Security -> Advisories -> Report a vulnerability** page to open a confidential disclosure.
2. **Maintainer Contact:** If GitHub Advisories are unavailable, open a minimal issue asking for a private contact channel without including exploit details or proof-of-concept payloads.

Please include:
- A clear description of the vulnerability and affected component (`S3 SigV4`, `PFENC1`/`PQC`, `Better Auth`, `Management REST API`, `MCP Server`, `planefs-engine`, or `Console SPA`).
- Exact reproduction steps or proof-of-concept test case.
- Potential impact and any suggested remediation.

We aim to acknowledge reports within **48 hours** and provide a coordinated remediation timeline once confirmed.

---

## Built-In Security Architecture

PlaneFS ships **secure by default**:

- **Post-Quantum Ready Cryptography:**
  - **Key Wrapping (`pfk2`):** Hybrid **NIST FIPS 203 `ML-KEM-768` + `AES-256-GCM`** via `HKDF-SHA-512` dual-PRF combiner protects every Tenant TKEK, Object DEK, Telegram Bot Token, and S3 Secret Key against Harvest-Now-Decrypt-Later (HNDL) threats.
  - **Object Payload Encryption (`PFENC1`):** Seekable 64 KiB `AES-256-GCM` frames (128-bit post-quantum symmetric security) with per-frame deterministic XOR nonces and context-bound AAD (`PFENC1|tenantId|bucketId|objectId|chunkIndex|frameIndex|isFinal`).
  - **Tamper-Evident Audit Log & DR Snapshots:** SHA-256 hash-chained audit records and Telegram manifest snapshots signed with **NIST FIPS 204 `ML-DSA-65`**.
  - **Transport PQC:** Native TLS 1.3 (`X25519MLKEM768` on Cloudflare Edge).
- **Fail-Closed Secrets:** Production runtimes refuse to boot if `BETTER_AUTH_SECRET` or `MASTER_ENCRYPTION_KEY` is missing, weak, or uses a known default. Self-hosted Bun generates mode-`0600` 256-bit random secrets when auto-provisioning.
- **Zero-Trust Three-Tier RBAC:** Strict least-privilege isolation across **Instance Admin**, **Workspace Admin**, and **Member / Read-Only** tiers for Console sessions, Management REST API (`pfs_mgmt_*`), and Streamable HTTP MCP tokens (`pfs_mcp_*`), with live DB role/ban re-verification on every request.
- **Defense-in-Depth HTTP Hardening:** Strict CSP, HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` on Console routes, `CORP: cross-origin` + script-blocking CSP on S3/streaming responses, CSRF `Origin` validation on cookie-authenticated mutations, and outbound SSRF URL filtering blocking cloud IMDS (`169.254.169.254`, `100.100.100.200`, `fe80::/10`) and non-HTTPS public processor URLs.

---

## Production Operator Hardening Checklist

- Generate distinct 256-bit secrets using `openssl rand -hex 32` for both `BETTER_AUTH_SECRET` and `MASTER_ENCRYPTION_KEY`, and store an offline encrypted backup of `MASTER_ENCRYPTION_KEY` (losing it permanently prevents decrypting stored chunks).
- Keep `Registration Mode` set to `invite_only`, `closed`, or `sso_only` (enable Cloudflare Turnstile if using `open`).
- Enable **2FA (TOTP)** and/or **Hardware Passkeys** on all Super Admin accounts.
- Never expose `planefs-engine` directly to the public internet—route external VPS processors over **Cloudflare Tunnel (`cloudflared`)** with Better Auth JWKS EdDSA JWT verification and optional Cloudflare Access Service Tokens.
- Mint narrowly scoped S3 keys (`PFSA*`) and bucket/prefix-sandboxed MCP tokens (`pfs_mcp_*`) instead of sharing admin credentials with automation agents.
