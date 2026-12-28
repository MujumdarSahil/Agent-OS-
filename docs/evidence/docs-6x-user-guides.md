# Evidence: user guides for the 6.x features

Branch `docs/6x-user-guides`, created from `origin/2.0` at `6bf91e6` (it did not exist yet, locally or on origin). Docs
only: no code, test or CI file changed.

## (a) What changed

| File | Change |
| --- | --- |
| `docs/how-to/company-rules.md` | New: company rules, two-person approval (6.1) |
| `docs/how-to/pii.md` | New: PII detection, labels, `redact`, `auto_redact` (6.2) |
| `docs/how-to/compliance.md` | New: data map, report, retention, erasure (6.3) |
| `docs/how-to/enterprise-sign-in.md` | New: OIDC, SAML, SCIM, TOTP MFA (6.4) |
| `docs/how-to/workspaces.md` | New: workspaces, roles, provider keys, backups (6.5) |
| `docs/how-to/external-kms.md` | New: AWS KMS, Vault Transit, GCP, Azure (6.6a) |
| `docs/how-to/server-mode.md` | New: `AGENTOS_PUBLIC_URL`, `agentos worker`, `AGENTOS_ROLE` (6.6-pre) |
| `docs/index.md`, `docs/feature-status.md` | Links to all seven; a table for 6.2 to 6.6 with what is not verified |
| `mkdocs.yml` | Seven navigation lines (approved by the owner; the strict build needs every page in the navigation) |

One commit per guide, one for the links, one for this report.

## (b) Commands and output

Run on Windows with `AGENTOS_FORBID_REAL_HOME=1`; home, master key, token and data paths pointed at an empty temp folder.

| Command | Result | Raw output |
| --- | --- | --- |
| `python scripts/gen_docs_reference.py --check` | exit 0, up to date | `raw/docs-6x-docs-job.txt` |
| `python -m mkdocs build --strict -d <temp>/site` | exit 0 | same file |
| `python scripts/check_doc_links.py --site <temp>/site --md README.md "docs/launch/*.md" "examples/mcp_demos/README.md"` | exit 0; 3765 site links and 83 Markdown links, 0 broken | same file |
| Name check (script: `raw/docs-6x-check-names.py.txt`) | exit 0; 334 found, 0 missing | `raw/docs-6x-name-check.txt` |
| `gitleaks git --redact --config .gitleaks.toml --log-opts="origin/2.0..HEAD"` (v8.30.1, the version CI pins) | exit 0 | below |

These are the steps of the CI `docs` job, except that the site is built into a temp folder. In the raw log the temp path
is replaced by `<temp>`; nothing else was edited.

```text
8 commits scanned.
scanned ~39921 bytes (39.92 KB) in 408ms
no leaks found
```

That scan covers the seven guides and the links commit. It was repeated after this report was committed, before the push;
that result is in the hand-over message.

gitleaks was downloaded with the owner's approval from its GitHub release into a temp folder; its SHA-256 matched the
digest GitHub publishes for the file.

First attempts that failed, for completeness: the name check first stopped because the temp home had no `AppData` folder,
then timed out because each `--help` started a new process; it now reads them in one process. The reference check first hit
a 60-second limit that I had set too low.

### Name check

For each guide the script looks up in the code: environment variables, routes (against `permissions_table.py`, with the
method and the role), CLI commands and options (against `--help`), UI labels (in `ui/src`), backticked identifiers,
package extras and use case paths. It lists the file and line of each hit. The YAML and JSON examples are parsed by the
product's own code (`parse_rules_yaml`, the `redact` schema, `PiiPolicy.from_env`, `merge_config`).

33 bold phrases are marked `PROSE?` because they are not in `ui/src`. I read them by hand: 32 are emphasis in the text.
One is a real label whose number is filled in at run time ("I confirm permanent deletion/redaction of these N item(s).",
`ui/src/pages/Compliance.tsx`). A hit is a text match, so a short label such as "Save" can match another place; the UI
paths were also read in the page source.

## (c) Tests

No test was added and no Python or UI test was run, because no code changed. Baseline counts are not affected. The use
case commands in the guides were checked for existence only; **they were not run for this task**. The verification labels
in the guides (MOCK, emulator, fake) come from `docs/evidence/6.*.md`.

## (d) Known gaps and findings

- **UI steps were checked in the source, not by clicking through a running server.**
- **Wrong package name in code messages (not fixed, code is out of scope).** On PyPI the project is `agentos-secure`;
  `agentos` belongs to an unrelated project (see `INSTALL.md`). These places still say `agentos[...]`, so a user who
  follows them would install someone else's package:
    - shown to users: `agentos/security/access/sso/oidc.py:56`, `agentos/security/access/sso/saml.py:52`,
      `agentos/engine/queue/redis.py:268`, `agentos/governance/telemetry.py:132`, and the "SKIPPED" messages of use cases
      30 and 31;
    - comments only: `agentos/security/pii/ner.py:3`, `agentos/storage/__init__.py:7`,
      `agentos/storage/mongo/__init__.py:4`.
- **Outdated texts (not fixed):**
    - `agentos/governance/compliance/report.py:346`: a report without rule changes says company rules are "not enabled in
      this 2.0 baseline";
    - `report.py:650`, `datamap.py:63` and `ui/src/pages/DataMap.tsx:171`: "not tagged (2.0 labels)" although 6.2 tags exist
      at run time;
    - `docs/COMPLIANCE.md`: describes 6.1 and 6.2 as not merged.
- **API only, no UI:** user groups for `different_groups`, and revealing a PII value.
- `RetentionPolicy.backups_days` exists in the model but no code that enforces it was found. The compliance guide does not
  mention it.

## (e) How to reproduce

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:NO_MKDOCS_2_WARNING="1"
.\venv\Scripts\python.exe scripts/gen_docs_reference.py --check
.\venv\Scripts\python.exe -m mkdocs build --strict -d $env:TEMP\agentos-site
.\venv\Scripts\python.exe scripts/check_doc_links.py --site $env:TEMP\agentos-site --md README.md "docs/launch/*.md" "examples/mcp_demos/README.md"
```

To read the guides as a site: `.\venv\Scripts\python.exe -m mkdocs serve`, then **How-to guides**.

## (f) PR and CI

No PR was opened, as instructed; the owner opens it. CI has not run on this branch.
