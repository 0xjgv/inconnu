# Inconnu

[![PyPI](https://img.shields.io/pypi/v/inconnu)](https://pypi.org/project/inconnu/)

Inconnu redacts PII and secrets from text and JSON, one way, fast enough to run on every query result an AI agent
sees. The core path is regular expressions, validators (Luhn, IBAN mod-97, `ipaddress`, `phonenumbers`) and the
standard library. It needs no model and no network.

```python
from inconnu import redact, redact_batch, redact_json

text, findings = redact(
    "Ping jane.doe@example.org or +1 415-555-2671 from 203.0.113.42"
)
# text     -> "Ping [EMAIL] or [PHONE] from [IP]"
# findings -> [{"type": "EMAIL", "start": 5, "end": 25, "confidence": 0.95, "detector": "regex"}, ...]
```

Findings carry the type, offsets into the input, a confidence and the detector. They never carry the value.

## Install

The `inconnu` command needs [uv](https://docs.astral.sh/uv/) and a POSIX shell (macOS, Linux, WSL). Install it, or
update it later with `inconnu update` (or `inconnu update v0.2.0` for one version):

```bash
curl -fsSL https://github.com/0xjgv/inconnu/releases/latest/download/install.sh | sh
```

The installer downloads `inconnu-<version>-py3-none-any.whl` and `checksums.txt` from
[GitHub Releases](https://github.com/0xjgv/inconnu/releases), checks the wheel's SHA-256, keeps it under
`~/.local/share/inconnu/releases` and installs it with `uv tool install`. `checksums.txt` is signed with this
[minisign](https://jedisct1.github.io/minisign/) key. `inconnu update` always checks the signature; `install.sh` checks
it when `minisign` is installed and warns when it is not:

```text
RWRReGpZNrXT60bmrY0IQGD5vLPBmlNwGcfZzXYkLchaAogZNhEHAQ3/
```

The one-liner runs `install.sh` before anything is verified. To verify the installer first (`checksums.txt` also
covers `install.sh`):

```bash
base=https://github.com/0xjgv/inconnu/releases/latest/download
curl -fsSLO "$base/install.sh" -O "$base/checksums.txt" -O "$base/checksums.txt.minisig"
minisign -Vm checksums.txt -P RWRReGpZNrXT60bmrY0IQGD5vLPBmlNwGcfZzXYkLchaAogZNhEHAQ3/
grep ' install.sh$' checksums.txt | shasum -a 256 -c - && sh install.sh
```

As a library:

```bash
uv add inconnu        # or: pip install inconnu
```

Python 3.10 or newer. The only dependency is `phonenumberslite` (pure Python, 2.7 MB).

### Releasing

`make release` (`BUMP=patch|minor|major`, default patch) tags the next version on `main` and pushes it; a
`pyproject.toml` version that was never tagged is released as is. The Release workflow (`publish.yml`) tests, builds
the wheel, `install.sh` and `checksums.txt`, signs `checksums.txt` in the `release` environment with the
`MINISIGN_SECRET_KEY` secret, uploads a draft, installs and updates from the draft, publishes it, then uploads the
wheel to PyPI. `make install-cli` installs the current checkout as the global `inconnu` command.

## API

- `redact(text, key=None) -> (redacted_text, findings)`. `key` is the column or JSON key the text came
  from; it lets a value be judged by its column (a `password` cell, a `phone` cell, a `request_id` cell).
- `redact_batch(cells, keys=None)` redacts many short texts, such as the cells of a query result.
- `redact_json(data)` redacts every string, integer, integral float and dict key in a JSON value,
  keeping its structure. Dict keys are the context for their values. A dict with `rows` (lists) and `cols` or
  `columns` (names, or objects with a `name`) gives each cell its column name. Two keys that redact to the same
  placeholder become `[EMAIL]` and `[EMAIL] (2)`. Tuples, such as database rows, are redacted and come back as lists.
  Types JSON lacks (dates, bytes, `Decimal`, sets, `sqlite3.Row`) come back unchanged and unredacted, so convert them
  first: `tuple()` for a set or a `sqlite3.Row`, then `json.loads(json.dumps(data, default=str))` for single values.

## CLI

```bash
echo "mail jane.doe@example.org" | inconnu            # text in, text out
inconnu --json < result.json > redacted.json          # JSON in, JSON out
```

Exit 0 on success, 2 when `--json` input is not JSON, 1 on any other error. On failure nothing is written to
stdout and the error message never quotes the input, so a caller that forwards stdout cannot leak unredacted data.
A stdlib-only caller can run it as a subprocess: `subprocess.run(["inconnu", "--json"], input=json.dumps(result), capture_output=True, text=True)`.

Text mode uses labels such as `Phone:` and `Passphrase:` as context. It also uses headers in Markdown pipe tables
to redact phone, contact, and credential cells while preserving the table. Label short passphrases explicitly so
the redactor can distinguish them from ordinary words.

## Use as middleware

Put inconnu between a sensitive data store and whoever reads the results: an AI agent, an analyst or a support tool.
[examples/redacting_middleware.py](examples/redacting_middleware.py) wraps a query function over a synthetic patients
table. Run it with `uv run python examples/redacting_middleware.py`.

- Rows and database errors leave through the same redacted path. An error message can quote a row.
- If redaction fails, the caller gets an error and no data.
- Column names go in with the rows, so each cell is judged by its column.
- The caller learns how many cells were hidden in each column, and can aggregate or drop those columns.
- The audit log holds only the status, the row count and the hidden-cell count. SQL text and column aliases can contain
  the values someone searched for, so they stay out.

The middleware hides the types listed under [Placeholders](#placeholders). It does not look for dates of birth,
street addresses or diagnoses, and it does not limit which rows a caller can query. Keep database permissions in place.

A coding agent can also run inconnu as a hook on its tool output. [examples/hooks](examples/hooks/README.md) shows the
setup for Claude Code and Codex.

## Placeholders

| Placeholder | Detects |
|---|---|
| `[EMAIL]` | email addresses |
| `[PHONE]` | phone numbers: international (`+` or `00`), `tel:` links, or national formats valid for the US and 15 other regions |
| `[IBAN]` | IBANs that pass mod-97 |
| `[CARD]` | payment card numbers that pass Luhn with a known issuer prefix; in a card-named column, any Luhn-valid number |
| `[SSN]` | US Social Security numbers |
| `[IP]` | IPv4 and IPv6 addresses, except loopback and unspecified addresses and IPv4 netmasks (255.x) |
| `[PERSON]` | person names: first-name and surname gazetteers, titles (Mr., Dr.), name columns, and non-Latin names (Chinese, Japanese, Korean, Cyrillic, Arabic, Greek) in context |
| `[SECRET:<kind>]` | `aws-access-key`, `github-token`, `gitlab-token`, `anthropic-key`, `openai-key`, `digitalocean-token`, `vault-token`, `telegram-bot-token`, `slack-token`, `slack-webhook`, `discord-webhook`, `stripe-key`, `google-api-key`, `npm-token`, `pypi-token`, `sendgrid-key`, `jwt`, `jwe`, `private-key`, `password-hash`, `url-password`, `bearer`, `basic-auth`, and `generic` for values of secret-named keys (`password=`, `client_secret:`, `"apiKey": ...`) |
| `[SECRET:entropy]` | unknown secrets: long tokens that look random for their charset |

The entropy detector leaves alone UUIDs, git SHAs and other hex hashes (unless a secret-like key is next to them),
digests (`sha256:`, `sha512-`), data URIs, public SSH keys, base64-encoded sentences, identifiers, paths, wheel tags,
and values under ID-like keys (`request_id`, `etag`, `checksum`). Company names are not redacted on purpose; names of
companies that are also person names (Morgan Stanley) can be.

## Confidence

Every candidate gets a confidence, reported in its finding. Below 0.5 it is dropped; at 0.5 or above it is redacted.
Low-confidence candidates (a bare word under `PASSWORD=`, a random token with no key nearby, a 16-digit run that
passes Luhn, a name with an unknown first name) are redacted too.

Details that are easy to miss:

- **Email:** Unicode and punycode domains are detected, including inside text without spaces.
- **Cards:** digit groups can be separated by spaces, hyphens, dots (`4111.1111.1111.1111`), or Unicode horizontal spaces.
- **Phones:** explicit `tel:` links and `00`-prefixed numbers with separators (`00 33 1 42 68 75 11`) are redacted. Without a phone key or label, single-dot decimal numbers (coordinates, amounts, floats) and CalVer/build strings (`2024.11.25.1145`) stay visible while dotted phone formats (`415.823.5025`, `01.42.68.75.11`, `030.1234.5678`, `030.12345678`) are redacted.
- **Person names:** software product and technical names (such as `Spring Boot`, `Google Cloud`, and labels with digits, acronyms or two CamelCase words, such as `JetBrains PyCharm`, in a generic `name` column) stay visible, while people whose first name or surname is also a product word are still redacted. Chinese, Japanese, Korean, Cyrillic, Arabic and Greek names are redacted in context (name columns, labels such as `姓名：`/`担当者：`/`Имя:`, titles/honorifics such as `さん`/`様`/`先生`/`님`/`씨`/`г-н`/`السيد`/`κ.`, Cyrillic patronymics, or a name followed by a human-action verb), while ordinary sentences and words in those scripts stay visible. A string in these scripts with no punctuation or space and no name key is not scanned.
- **IPv4:** a four-part version number such as `4.12.3.8` looks the same as an address, so it is redacted.
- **Documentation values:** in free text, `example.com`, `example.net` and `example.org` emails and RFC 5737 addresses
  (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) stay visible next to words such as "example" or "documentation". They are
  still redacted in PII columns.
- **Code under a secret name:** calls, subscripts and `$VARS` stay visible. So do references that start with a known
  prefix such as `settings.` or `process.`, when the assignment has spaces around `=`
  (`password = settings.DB_PASSWORD`), and Terraform references (`password = var.db_password`, or an
  attribute of an AWS, Azure, Google, Kubernetes, Random, TLS or Vault resource). Other dotted references are redacted.
- **AWS access key IDs:** a value under an explicit name such as `AWS_ACCESS_KEY_ID=` is redacted whatever its format,
  unless it is a placeholder or a code reference.
- **Command lines:** the password in `curl -u user:password` is redacted.

## Evals

`make eval` generates labeled data (synthetic positives for every type; negatives shaped like Corgea data plus real
standard-library and `uv.lock` lines), scores inconnu, detect-secrets and a regex-only phone detector, prints the
tables and writes `evals/results/`. `make eval-baseline` adds inconnu 0.1.1 and raw spaCy `en_core_web_sm` PERSON
entities, run in their own venv.
Thresholds and allowlists were tuned on the dev split; the numbers below are the held-out test split
(`evals/results/test.md`).

| type | precision | recall | 0.1.1 precision | 0.1.1 recall |
|---|---|---|---|---|
| EMAIL | 0.997 | 1.000 | 0.865 | 1.000 |
| PHONE | 0.996 | 0.937 | 0.651 | 0.927 |
| IBAN | 1.000 | 1.000 | 0.993 | 1.000 |
| CARD | 0.986 | 0.973 | - | 0.000 |
| SSN | 1.000 | 1.000 | - | 0.000 |
| IP | 1.000 | 1.000 | - | 0.000 |
| PERSON | 0.933 | 0.765 | 0.395 | 0.725 |
| PERSON, raw spaCy en_core_web_sm | 0.381 | 0.730 | | |
| SECRET (21 kinds, n=1370) | 0.976 | 0.990 | - | 0.239 (any label) |
| SECRET, detect-secrets 1.5 | 0.695 | 0.454 | | |

Lowest secret recall: entropy 0.954. False-redaction rate (share of negative records with any redaction, 21 categories): 0.012 (0.1.1: 0.519); the entropy detector alone: 0.0055. Below 0.95 precision or 0.90 recall: PERSON (precision 0.933, recall 0.765: first names outside the gazetteers, and companies named after people) and SECRET:entropy precision (0.904: random request and object IDs with no key nearby look exactly like secrets, so they are redacted). Negatives include real standard-library lines, which name real authors; redacting those counts as a false redaction here.

Latency on Python 3.14.10 (arm64): p50 12.8 µs and p99 90.3 µs per cell under 200 characters; p50 410.1 µs and p99 1110.3 µs per KB; a 10k-cell batch (95% clean cells) in 0.137 s (73165 cells/s). Adversarial 10-16 KB cells stay under 0.5 s (tests). inconnu 0.1.1 took 0.79 ms per record on the same data. The real-code negatives come from the running interpreter's standard library, so results carry the data hash and Python version they were made with.

## Scoreboard

Run `make score` to measure the working detector on the frozen corpus. Minimize weighted leak and false-redaction cost while passing all four gates. Every detector PR appends a row with `make scoreboard LABEL="description"`. Explain declines in guarded metrics with `REASON="explanation"`. Use `make scoreboard-holdout` to sanity-check a fresh seed, and reserve the test split for releases. The [scoreboard](evals/SCOREBOARD.md) records the corpus, costs, gate definitions and historical rows.

### Frozen regression check

The required `frozen-eval` check compares the proposed merge commit with its exact `main` base
and posts its result on the PR's head commit.
It fails when fully or partially exposed spans increase in any secret or PII category, false redactions increase in
either negative bucket, or a named case produces the wrong output. Reports list newly failing
and recovered case IDs, even when counts stay equal. Pushes to `main` also record a report for each
new first-parent commit. Timing and the release holdout follow their existing workflows.

The corpus version lives in [evals/frozen](evals/frozen). Version 1 uses a saved dev corpus
and named cases from PR #31. Its checksum covers the uncompressed JSONL bytes followed by the
named-case file's bytes. Update the corpus and evaluator separately from detector changes so
each comparison uses the same rules and inputs. The CI job uses the evaluator from the default
branch. It runs each detector in a read-only container without network access and installs the
version of `phonenumberslite` recorded in that revision's lockfile.

To compare two trusted local revisions, use
`python -m evals.frozen_eval BASE CANDIDATE --native --output report.json`.
Omit `--native` to run both revisions in the CI container.

## Migrating from 0.1

0.2.0 is a rewrite. `Inconnu`, `Config`, pseudonymization and `restore()`, the spaCy pipeline, custom NER components,
the healthcare, legal and education patterns, async helpers and `inconnu-download` are gone. Use
`redact()` / `redact_batch()` / `redact_json()`. See [CHANGELOG.md](CHANGELOG.md).

## License

MIT. Name gazetteers: US Census Bureau 1990 name files (public domain) and
[popular-names-by-country-dataset](https://github.com/sigpwned/popular-names-by-country-dataset) (CC0).
The built-in Chinese, Japanese, Korean and Arabic surname/given-name lists and non-person word lists in `inconnu/person.py` were authored directly from general knowledge without a third-party dataset.
