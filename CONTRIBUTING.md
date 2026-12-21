# Contributing to KuroPass

Thank you for contributing to KuroPass!

## Licensing & Repository Boundaries

- **Open-Source Repository (`crates/*`, `apps/*`, `deploy/*`, `scripts/*`)**: Dual-licensed under **`MIT OR Apache-2.0`**. By submitting a pull request, you agree to license your contribution under `MIT OR Apache-2.0`.
- **Commercial Cloud Separation**: Hosted billing, quotas, and payment logic for `sync.kuropass.com` live in a separate private repository (`kuropass-cloud`). Keep `crates/veyl-relay` and open-source clients free of proprietary billing or license checks.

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

# 3. End-to-end release manifest & CLI self-update checks
bash scripts/e2e_release_update.sh
```

For web changes under `apps/kuropass_web/`:
- Maintain strict Content Security Policy compatibility (**no inline `style="..."` or inline `<script>` handlers**).
- Run `python3 scripts/generate_release_manifest.py` whenever release artifacts change.
