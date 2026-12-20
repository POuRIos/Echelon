# Contributing to Echelon

Thank you for your interest in contributing to **Echelon**. This guide covers the local development workflow, test expectations, and UI/accessibility standards.

---

## Prerequisites

- **OS:** Windows 10 or Windows 11 (x64)
- **Rust:** Stable toolchain (Edition 2021), e.g. `x86_64-pc-windows-gnullvm` or `x86_64-pc-windows-msvc`
- **Runtime:** Microsoft Edge **WebView2 Runtime** (pre-installed on Windows 11)
- **Optional Data Plane:** `wintun.dll` (for System-Wide TUN mode testing)

---

## Local Development Workflow

```powershell
# Clone and run all 23 integration & unit test suites
git clone https://github.com/POuRIos/Echelon.git
cd Echelon
cargo test --no-fail-fast

# Build optimized release binary
cargo build --release --bin Echelon

# Run headless UI/API server for rapid frontend iteration
cargo run -- --headless --port 8787
```

---

## Engineering & UI Standards

1. **Zero-Warning Policy:** All Rust targets (`cargo test --no-fail-fast` and `cargo build --release`) must compile cleanly with zero warnings.
2. **Progressive Disclosure & Accessibility (WCAG 2.2 AA):**
   - Preserve `[hidden] { display: none !important; }` in `src/ui/styles.css`.
   - Use semantic CSS variables (`--fg`, `--muted`, `--accent2`) — never deprecated tokens.
   - All icon-only buttons must carry descriptive `aria-label` attributes; dynamic status regions must declare `aria-live="polite"`.
   - Interactive controls must support keyboard navigation and visible `:focus-visible` outlines, and respect `@media (prefers-reduced-motion: reduce)`.
3. **Bilingual Parity (`EN` / `FA` RTL):**
   - Any new `I18N` key in `src/ui/app.js` must be added to **both** `I18N.fa` and `I18N.en` with zero duplicate keys (enforced by `tests/v2_1_ux_a11y_and_polish_tests.rs`).
4. **Security & Ownership Boundaries:**
   - Never log or serialize raw DPAPI secrets, controller Bearer tokens, or user subscription tokens in plaintext responses.
   - Ensure every mutating route preserves `Host` / `Origin` / `Sec-Fetch-Site` protections.

---

## Pull Request Checklist

- [ ] `cargo test --no-fail-fast` passes with 0 failures and 0 warnings
- [ ] UI changes tested in both English (`LTR`) and Persian (`RTL`), across Dark, AMOLED, and Light themes
- [ ] Responsive behavior checked at `1280×800`, `1024×640`, and `640×540` with zero horizontal overflow
- [ ] Conventional Commit message format used (`feat:`, `fix:`, `perf:`, `docs:`, `test:`)
