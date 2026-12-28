# Contributing to PlaneFS

Thank you for your interest in contributing to **PlaneFS**! PlaneFS is open-source under the **GNU General Public License v3.0 (`GPL-3.0-only`)**, and we welcome bug reports, security audits, protocol improvements, documentation fixes, and feature pull requests.

---

## Development Prerequisites

| Tool | Minimum Version | Purpose |
| :--- | :--- | :--- |
| **Node.js** | `22+` | Workspace tooling, Vite, Wrangler |
| **pnpm** | `10+` (`11.x` recommended) | Monorepo dependency management |
| **Bun** | `1.3+` | Self-hosted server runtime & TypeScript test runner |
| **Rust (`cargo`)** | `1.85+` (edition 2021) | Optional high-throughput `planefs-engine` sidecar |
| **Wrangler** | Bundled via workspace | Cloudflare Workers local dev & dry-run builds |

---

## Repository Layout

```text
.
├── apps/
│   ├── cli/                # @planefs/cli — Device-flow operator & migration CLI
│   ├── engine-rs/          # planefs-engine — Rust streaming, PFENC1, RS(k,m) & FFmpeg sidecar
│   ├── server/             # @planefs/server — Self-hosted Bun server (SQLite/PostgreSQL)
│   ├── web/                # @planefs/web — 100% shadcn/ui (Base UI) Console SPA
│   └── worker/             # @planefs/worker — Cloudflare Workers native entrypoint (Free & Paid)
├── packages/
│   ├── contracts/          # @planefs/contracts — Shared DTOs, Zod schemas, RBAC permissions
│   └── core/               # @planefs/core — Unified Hono app, S3 protocol, PFENC1/PQC, MCP, Auth
├── deploy/                 # One-click Cloudflare (Free, Free+R2, Paid), Docker & VPS Processor kits
├── docs/                   # Architecture, S3/Streaming, Management REST API & MCP guides
├── assets/                 # Brand SVGs, icons, OpenGraph card & console screenshots
└── tests/                  # End-to-end Bun test suites (S3, Auth, Crypto, PQC, Streaming, MCP)
```

---

## Local Setup

```bash
# 1. Install all workspace dependencies
pnpm install

# 2. Build the Console UI SPA
pnpm build:web

# 3. Start the self-hosted server in memory-transport mode (no Telegram tokens required)
PLANEFS_TRANSPORT_MODE=memory pnpm dev:server

# Console UI:  http://localhost:9000/_planefs/
# S3 Endpoint: http://localhost:9000/
# MCP Server:  http://localhost:9000/_planefs/mcp
```

For hot-reloading UI development, run the server in one terminal and `pnpm dev:web` in another (Vite proxies `/_planefs/api` to `localhost:9000`).

---

## Engineering Standards & Quality Gates

Every pull request **must** pass the full verification gate with zero errors and zero warnings:

```bash
RUSTFLAGS="-D warnings" pnpm verify:all
```

This runs:
1. **`pnpm typecheck`** — `tsc --noEmit` across all 6 TypeScript workspaces.
2. **`pnpm lint`** — `eslint --max-warnings=0 src` on `@planefs/web`.
3. **`pnpm build:web`** — Production Vite build of the Console SPA.
4. **`pnpm build:worker`** — Wrangler dry-run bundle check for Cloudflare Workers (`workerd` compatibility).
5. **`pnpm test`** — Full Bun test suite across `tests/` (Crypto, PQC, Better Auth, S3 wire compatibility with `@aws-sdk/client-s3` v3, Streaming media, Management API & Scoped MCP RBAC).
6. **`pnpm test:rust`** — Rust unit + HTTP integration test suite in `apps/engine-rs` with warnings denied.

### Strict Architectural Rules

- **Zero Cloudflare Lock-In & Cloudflare Free Parity:** Core changes in `packages/core` MUST work in both Cloudflare `workerd` (no Node-only APIs in Workers paths, PBKDF2 `<= 100k` iterations, D1-safe SQLite batching) and self-hosted Bun Docker.
- **Zero-Collision Routing:** All control plane, auth, streaming gateway, and MCP routes stay under `/_planefs/*` so they never collide with valid RFC 1123 S3 bucket names.
- **100% shadcn/ui (Base UI) Frontend:** Never introduce raw `<button>`, `<input>`, `<select>`, `<textarea>`, `window.confirm`, or `window.alert` inside `apps/web/src/views/` or `apps/web/src/components/` outside `src/components/ui/`. Use the official shadcn/ui primitives enforced by ESLint.
- **Security by Default:** Never weaken cryptographic defaults (`PFENC1`, `ML-KEM-768`, `ML-DSA-65`), fail-closed secret checks, SSRF guards, CSRF origin verification, or three-tier RBAC scoping.
- **No Unnecessary R2 Usage:** Telegram channels remain the authoritative storage backend. Any R2 interaction must remain strictly opt-in, bounded, and ephemeral/cache-only.

---

## Commit & Pull Request Guidelines

- Follow **Conventional Commits** (e.g., `feat(s3): ...`, `fix(mcp): ...`, `docs(deploy): ...`, `refactor(web): ...`, `security(crypto): ...`).
- Keep commits atomic and cleanly scoped.
- Add or update automated tests in `tests/` or `apps/engine-rs/tests/` for every behavioral change or bug fix.
- Update relevant documentation (`README.md`, `docs/*`, `deploy/*/README.md`) when adding flags, endpoints, or deployment options.

---

## Licensing

By contributing to PlaneFS, you agree that your contributions will be licensed under the **GNU General Public License v3.0 (`GPL-3.0-only`)**. See [`LICENSE`](LICENSE) for details.
