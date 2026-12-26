# Use case 33: master key in an external key manager (6.6a)

MOCK only: the real CLI and FastAPI app in an isolated temp home (File storage). The external key manager is AWS KMS
emulated in-process by [moto](https://github.com/getmoto/moto) (a dev dependency): this is not LIVE AWS. Design and
threat model: [docs/evidence/6.6a.md](../../../docs/evidence/6.6a.md).

```powershell
$env:AGENTOS_FORBID_REAL_HOME="1"; $env:AGENTOS_MOCK_LLM="1"
.\venv\Scripts\python.exe -m pip install "moto[kms]==5.2.7"
.\venv\Scripts\python.exe examples\usecases\33-kms\run.py
```

CI runs it through `tests/e2e/test_usecase_33.py`.

## Benign

- An instance in today's local mode holds a vault secret and audit entries in `default` and in workspace `acme`.
- `agentos kms migrate --to aws --key-id <arn> --dry-run` prints the plan and writes nothing.
- `agentos kms migrate --to aws --key-id <arn> --remove-local-key` backs up every workspace first (the `default`
  archive carries the local master key, encrypted with the admin's passphrase). It then wraps every data key with the
  KMS key, opens every vault and verifies every audit chain under the new wrapping, and only then switches. Last, it
  removes the plaintext master key file.
- With `AGENTOS_KMS_PROVIDER=aws` and `AGENTOS_KMS_KEY_ID=<arn>`, AgentOS starts and the secret is there.
- `agentos kms rotate` rewraps every data key. No data key changes and nothing is re-encrypted. Retired versions are
  kept until `--purge-retired`. Migration and rotation are in the instance audit log.
- A KMS-mode backup carries only KMS-wrapped data keys.
- A byte scan of every file the instance wrote finds no canary secret and no data key. The scan checks raw, hex and
  base64 forms.

## Attack inputs

| Input | Expected |
| --- | --- |
| Someone with write access to the keyring swaps acme's wrapped data key for default's | Does not open (scope-bound wrapping); start refused |
| AgentOS started with a wrong key id | Refuses to start ("Key manager check failed") |
| A plaintext master key file left behind or planted next to a KMS-mode instance | Refuses to start unless `AGENTOS_KMS_FALLBACK_LOCAL=1` is set explicitly |
| Code asks a key handle to export its key | Refused |
| The KMS key is disabled (revoked permission) while AgentOS runs, after the cache TTL | Writes are refused with 503, nothing is stored; no silent local fallback |
| `--include-master-key` backup in KMS mode | Refused |
