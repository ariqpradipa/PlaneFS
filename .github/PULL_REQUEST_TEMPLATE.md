## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Security / Cryptography hardening
- [ ] Refactor / Performance improvement
- [ ] Documentation / Deploy templates

## Verification Checklist

- [ ] `RUSTFLAGS="-D warnings" pnpm verify:all` passes cleanly locally
- [ ] Works on both Cloudflare Workers (`workerd`) and Self-Hosted Bun Docker
- [ ] Any UI changes use official shadcn/ui (Base UI) components with zero ESLint warnings
- [ ] Added/updated automated tests in `tests/` or `apps/engine-rs/tests/`
- [ ] Updated relevant docs (`README.md`, `docs/`, `deploy/`) if applicable
