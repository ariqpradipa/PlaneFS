# Changelog

All notable changes to **PlaneFS** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-28

### Added
- **Full S3-Compatible Data Plane (`packages/core/src/s3/`):**
  - AWS SigV4 header & presigned URL authentication, Path-Style & Virtual-Hosted-Style addressing, and SigV4 Presigned Browser `POST` policies.
  - Full 2025/2026 AWS SDK checksum suite (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, `CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`, `Content-MD5`, plus algebraic `FULL_OBJECT`/`COMPOSITE` multipart combination).
  - Multi-GB automatic sharding (`MultipartUpload`), O(1) zero-copy `CompleteMultipartUpload`, `CopyObject`, and `UploadPartCopy` (with byte ranges).
  - Bucket Versioning + DeleteMarkers, CORS, Tagging, Lifecycle rules, JSON Bucket Policies, Object Lock (WORM), Conditional Writes (`If-None-Match`, `If-Match`), `HEAD ?partNumber=N`, `416 Content-Range`, `304 Not Modified`, and Telegram `FloodWait` -> S3 `503 SlowDown`.
- **Universal Media & High-Speed Streaming (`/_planefs/stream/*` + S3):**
  - Arbitrary byte-range (`HTTP 206`) & `If-Range` timestamp seeking across multi-chunk encrypted objects, Cloudflare Free open-range windowing, 3-chunk lookahead prefetch, HLS/DASH manifest rewriting, universal MIME detection (video, audio, images, RAW/HEIC, PDF, 3D models, fonts, archives), and HMAC-signed short-lived playback URLs.
- **Post-Quantum Ready Cryptography (`PFENC1` + NIST FIPS 203/204):**
  - 3-tier seekable `AES-256-GCM` 64 KiB frame encryption (`Master KEK -> Tenant TKEK -> Object DEK`).
  - Hybrid `ML-KEM-768` + `AES-256-GCM` (`pfk2`) key wrapping by default (with transparent `pfk1` compatibility).
  - `ML-DSA-65` signed hash-chained immutable audit logs and Telegram disaster recovery manifest snapshots.
- **Multi-User & Multi-Tenant Auth (`Better Auth`):**
  - Atomic Super Admin first-run bootstrap, 4 registration modes (`invite_only`, `closed`, `open` + Turnstile, `sso_only`), Organizations, Teams, Passkeys, 2FA TOTP, OAuth/OIDC (Telegram, GitHub, Google, Cloudflare Access), RFC 8628 Device Flow (`planefs login`), and live ban-to-S3/MCP revocation.
- **Management REST API & Scoped Streamable HTTP MCP Server:**
  - Full zero-trust three-tier RBAC (**Instance Admin**, **Workspace Admin**, **Member / Read-Only**) with OpenAPI 3.1 discovery (`/_planefs/api/v1/openapi.json`) and 20+ scoped MCP tools at `/_planefs/mcp`.
- **Optional Rust Processor (`apps/engine-rs` / `planefs-engine`):**
  - Byte-for-byte compatible `PFENC1` streaming encryption & partial-frame seek decryption, multi-chunk assembly in a single subrequest, Reed-Solomon `RS(k, m)` cross-channel erasure coding, `ffmpeg` media thumbnails, and EdDSA JWKS JWT auth.
- **Enterprise Web Console (`apps/web`):**
  - 100% official shadcn/ui (Base UI) SPA mounted at `/_planefs/` with strict zero-raw-HTML ESLint rules, split-panel auth, guided first-run wizard, storage telemetry charts, virtualized object browser with interactive media/image/chunk inspectors, resumable multipart upload queue, and MCP/S3 credential management.
- **4 Portable Deployment Kits (`deploy/`):**
  - Cloudflare Workers Free ($0/mo zero-card), Cloudflare Free + Bounded Opt-In Micro-R2, Cloudflare Free + External VPS Processor (`cloudflared`), Cloudflare Workers Paid Pro (Containers + KV + R2), and Self-Hosted Docker (SQLite/PostgreSQL).
- **Bespoke Brand Identity:**
  - Custom PlaneFS geometric origami-vault logo, full favicon/PWA icon pack, OpenGraph social card, and GPL-3.0-only licensing.
