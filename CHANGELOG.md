# Changelog

## Unreleased

Removed (breaking)
- The optional `Scorer`, the `scorer` parameter of `redact()`, `redact_batch()` and `redact_json()`, the CLI's
  `--scorer` flag and `INCONNU_SCORER`: every candidate at confidence 0.5 or above is now redacted, as it was with the
  scorer off. Its live answers barely ranked the uncertain band, and of 70 cards, tokens, names and phone numbers
  stored under reference-like keys such as `order_ref` it cleared 8 (7 cards, 1 token), so a model reading a masked
  description cannot judge that a value is safe to leave.

Added
- Internationalized email addresses, in Unicode (`mail@пример.рф`, `mail@उदाहरण.भारत`) and punycode
  (`mail@example.xn--p1ai`), and addresses written inside unspaced scripts such as Chinese or Thai.
- Card numbers grouped with Unicode horizontal spaces.
- AWS and GitHub credentials next to underscores, and live Stripe keys embedded after an underscore.
- DigitalOcean, HashiCorp Vault and Telegram bot tokens, and the password in `curl -u user:password`.
- Any value under an explicit AWS access key ID name, such as `AWS_ACCESS_KEY_ID=`, that is not a recognized
  placeholder or code reference.
- 7-15 digit values under phone columns, bare 19-digit Visa numbers outside non-card ID keys, and more name forms:
  `Mc`/`De` surnames, international titles, post-nominals and Dutch particles.
- Explicit `tel:` links (regardless of numbering plan) and `00`-prefixed international phone numbers with separators (`00 33 1 42 68 75 11`).
- Payment card numbers separated by dots in standard PAN group widths (`4383.6803.6792.4147`).
- Non-Latin person names in Chinese, Japanese, Korean, Cyrillic, Arabic and Greek prose and `name` columns (using labels, titles/honorifics, Cyrillic patronymics, or human-action verbs while keeping ordinary words and sentences visible).

Changed
- In free text, `example.com`, `example.net` and `example.org` emails and RFC 5737 addresses stay visible next to words
  such as "example" or "documentation".
- Card numbers must match their issuer's length, except under card columns.
- `redact_json()` classifies nested keys with their parent key, and Markdown table headers follow the same key rules,
  so headers such as `SSN`, `Card Number` and `**phoneNumber**` redact their columns.

Fixed
- `redact_json()` redacts tuples and returns them as lists. It used to return them unredacted, which exposed rows passed
  straight from a database driver such as `sqlite3`.
- Passwords containing `(`, `[` or a leading `$`, URL passwords that start with a digit and contain `/`, and passwords
  in comma-joined URLs no longer leak. SendGrid keys ending in `-` are redacted whole.
- Terraform references (`password = var.db_password`) and Helm templates (`password: {{ .Values.password }}`) under a
  secret name stay visible.
- Names followed by interface words such as "Settings" are redacted, and company names with a legal suffix after a
  mention or title are not.
- SSNs written in non-ASCII digits are validated like ASCII ones.
- Phone numbers are no longer kept in a process-wide cache.
- Single-dot decimal numbers (coordinates, amounts, floats in text and JSON) and CalVer/build strings (`2024.11.25.1145`) stay visible without a phone key or label, while dotted national phone formats stay redacted.
- Product and technical names (such as `Spring Boot`, `Google Cloud`, and labels with digits, acronyms or two CamelCase words in `name` columns) stay visible instead of reading as `[PERSON]`, while people whose names share product words remain redacted.

## 0.2.0 (2026-11-19)

A rewrite as a one-way PII and secrets redactor for query results that reach AI agents. Breaking.

Added
- `redact()`, `redact_batch()` and `redact_json()` with typed placeholders (`[EMAIL]`, `[PHONE]`, `[IBAN]`, `[CARD]`,
  `[SSN]`, `[IP]`, `[PERSON]`, `[SECRET:<kind>]`, `[SECRET:entropy]`) and findings without values.
- Secret rules for 19 provider and credential formats, secret-named key/value pairs, and an entropy detector for
  unknown secrets that leaves hashes, UUIDs, digests, paths and identifiers alone.
- Person names from first-name and surname gazetteers (US Census 1990, popular-names-by-country CC0) instead of spaCy.
- `inconnu` CLI: text or `--json` on stdin; fails closed with no stdout on error. `inconnu version`, and
  `inconnu update [VERSION]`, which installs a signed GitHub release with uv.
- `install.sh` and signed GitHub Releases (`make release`); the release workflow still publishes the wheel to PyPI.
- Optional `Scorer` for the uncertain band (System One `noul` over TypeSafe, OpenRouter, Respan); off by default,
  fails closed, sends only masked shapes.
- `evals/`: labeled data generator, runner, baselines (inconnu 0.1.1, raw spaCy, detect-secrets) and results.

Removed
- `Inconnu`, `Config`, `ProcessedData`, `NERComponent`, the exceptions module, pseudonymization, `restore()` and
  `deanonymize()`: the redactor is one-way.
- spaCy and every language model, `inconnu-download`, custom NER components and multilingual pipelines: the
  gazetteer heuristic scored F1 0.84 on PERSON against 0.50 for spaCy `en_core_web_sm` (evals/results/test.md).
- Healthcare, legal, education, HR and support patterns (MRN, NPI, DEA, ICD, case and student numbers and more),
  text-structure regexes, async helpers, examples and the notebook.
- Bitbucket pipeline and its Corgea auto-fix script.

Changed
- `phonenumbers` replaced by `phonenumberslite` (same API, no geocoding data: 2.7 MB instead of 23 MB).
- Dependencies refreshed and locked with uv; development on Python 3.14, still supporting 3.10+.
