# Contributing to KuroPass

Thank you for contributing to KuroPass!

## Licensing & Repository Boundaries

- **Open-Source Core (`crates/*`, `apps/*`, `deploy/*`, `scripts/*`)**: Dual-licensed under **`MIT OR Apache-2.0`**. By submitting a pull request to open-source paths, you agree to license your contribution under `MIT OR Apache-2.0`.
- **Commercial Cloud (`cloud/kuropass-cloud`)**: Proprietary crate for `sync.kuropass.com`. Keep billing/quota/payment logic strictly inside `cloud/kuropass-cloud` and never leak proprietary assumptions into `crates/veyl-relay` or open-source clients.

---

## Prerequisites

- **Rust** stable toolchain (`cargo`, `rustfmt`, `clippy`)
- **Flutter SDK `3.38.7+`** (for `apps/veyl_app`)
- **Python 3.10+**, `sqlite3`, `docker` (optional for release manifest & container E2E checks)

---

## Development & Verification Checklist

Before opening a pull request, run:

```bash
# 1. Rust workspace tests
cargo test --workspace

# 2. Flutter static analysis and tests
(cd apps/veyl_app && flutter analyze && flutter test)

# 3. End-to-end commercialization, sync, security & web CSP checks
bash scripts/e2e_commercial_system.sh

# 4. End-to-end release manifest & CLI self-update checks
bash scripts/e2e_release_update.sh
```

For web changes under `apps/kuropass_web/`:
- Maintain strict Content Security Policy compatibility (**no inline `style="..."` or inline `<script>` handlers**).
- Run `python3 scripts/generate_release_manifest.py` whenever release artifacts change.
