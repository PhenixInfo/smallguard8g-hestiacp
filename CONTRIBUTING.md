# Contributing to SmallGuard 8G for HestiaCP

Thank you for helping. The project is maintained by Phenix Info; new versions are published only on the official repository.

## Reporting a false positive

A false positive is a legitimate request blocked with a 403. Open an issue with:

- the **signature** shown in *SmallGuard 8G → Activity* (for example `8G-QS-030` or `SG-XSS`);
- the **method and path** of the request, and the query string with any personal data, tokens or secrets replaced by `xxx`;
- the **application** (WordPress, PrestaShop, other) and the plugin or module involved;
- the SmallGuard version (shown in the panel header).

While waiting for a fix, add a per-domain **exception** (rule + method + exact path) from the domain's advanced settings rather than editing the rules.

## Reporting a bypass or vulnerability

Do not open a public issue: follow [SECURITY.md](SECURITY.md).

## Code contributions

- Start with [docs/en/architecture.md](docs/en/architecture.md): files, rule order, security model.
- Engine: `app/sg8g.py` (Python 3.9+, standard library only). Panel: `panel/` (PHP 8, no framework, no external assets). Scripts: `install.sh`, `uninstall.sh`, `reapply-all.sh`.
- `app/8g.rules` is the unmodified 8G v1.5 file; its SHA-256 is checked by the installer. Rule changes go into the SmallGuard rules in `app/sg8g.py`.
- Every new rule needs regression tests for what it blocks **and** for look-alike legitimate requests (see `tests/test_v079.py`, which starts a real Apache).
- When a change alters the generated files, raise `RULES_VERSION` in `app/sg8g.py`: domains saved earlier are then flagged to be saved again. Regenerate the rule list with `python3 tools/rules_doc.py`.
- In the panel, every value printed with `<?= ?>` goes through `sg8gEscape()` unless it is a number or a fixed text; a test checks it.
- Shell commands keep the HestiaCP header (`# info`, `# options`, `# example`).
- The interface, code comments and changelog are in French; issues and pull requests in English or French are both fine. Translations are welcome: please open an issue first to agree on the approach.
- Keep files with LF line endings (enforced by `.gitattributes`).

Before opening a pull request:

```bash
python3 -m unittest discover -s tests -v     # tests needing Apache, PHP or root are skipped when unavailable
for f in panel/*.php; do php -l "$f"; done
node --check panel/menu.js && node --check panel/ui.js
shellcheck install.sh uninstall.sh reapply-all.sh
python3 tools/rules_doc.py
find . -type f ! -name SHA256SUMS ! -path './.*' ! -path '*/__pycache__/*' | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
```

The installer refuses an archive whose `SHA256SUMS` does not match, so regenerate it after any change. Continuous integration runs the same checks.

By contributing, you agree that your contribution is released under the project license, GPL-3.0-or-later.
