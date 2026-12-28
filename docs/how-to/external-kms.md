# Keep the master key in an external key manager (KMS)

Goal: stop keeping AgentOS's master key in a file on the server. Each workspace has its own data key, and those data keys
are encrypted ("wrapped") by a key that never leaves AWS KMS, HashiCorp Vault Transit, Google Cloud KMS or Azure Key
Vault.

!!! warning "Verification status"
    Beta.

    - **AWS KMS:** tested against an emulator (moto) only.
    - **Vault Transit:** tested against a Vault development server and a fake.
    - **Google Cloud KMS and Azure Key Vault:** tested against **fake clients only**, not verified against the real
      services.

## Who can use it

The move is done on the **command line** by whoever runs the server. Status and rotation are also in the UI for admins of
the `default` workspace. Works in Standalone and Platform. Without any of this, AgentOS uses a local master key.

## Settings

| Variable | Meaning |
| --- | --- |
| `AGENTOS_KMS_PROVIDER` | `local` (default), `aws`, `gcp`, `azure` or `vault` |
| `AGENTOS_KMS_KEY_ID` | The key, see below |
| `AGENTOS_KMS_CACHE_TTL_S` | How long an unwrapped data key stays in memory: 300 seconds by default, 30 to 3600 |
| `AGENTOS_KMS_FALLBACK_LOCAL` | `1` allows a local key next to the KMS. Off by default |

| Provider | Extra | Key id | Credentials |
| --- | --- | --- | --- |
| `aws` | `kms-aws` | Key ARN or alias | The standard AWS chain |
| `gcp` | `kms-gcp` | CryptoKey resource name | Google's standard chain |
| `azure` | `kms-azure` | Key URL | Azure's standard chain |
| `vault` | none | Transit key name | `VAULT_ADDR` (https unless local) and `VAULT_TOKEN` or `AGENTOS_KMS_VAULT_TOKEN_FILE`; the mount is `AGENTOS_KMS_VAULT_MOUNT` (default `transit`) |

Install an extra like this (the package on PyPI is `agentos-secure`, see [Install](../getting-started/install.md)):

```powershell
pip install --pre "agentos-secure[kms-aws]"
```

## Steps: move to a KMS (AWS as the minimal example)

1. Create the key at the provider and give the server's identity the right to encrypt and decrypt with it. For Vault, use
   a policy that allows only `transit/encrypt/<your-key>` and `transit/decrypt/<your-key>`: with a wider policy, a
   mistyped name silently creates a new key.
2. **Stop AgentOS.** Do not set `AGENTOS_KMS_PROVIDER` yet: during the move it must describe the *current* setup.
3. See what would happen. Nothing is written:

    ```powershell
    agentos kms migrate --project my-project --to aws --key-id <your-key-arn> --dry-run
    ```

4. Do it:

    ```powershell
    agentos kms migrate --project my-project --to aws --key-id <your-key-arn> --remove-local-key
    ```

    AgentOS asks for a backup passphrase, backs up every workspace, checks that every vault and audit log opens with the
    new key, and only then switches.

    !!! danger "Keep the passphrase and the backup"
        `--remove-local-key` deletes the local master key file. Its only copy is then in the encrypted backup of
        `default`. Without the option the file stays, and AgentOS refuses to start in KMS mode until it is gone or
        `AGENTOS_KMS_FALLBACK_LOCAL=1` is set.

5. Set the new configuration and start AgentOS:

    ```powershell
    $env:AGENTOS_KMS_PROVIDER = "aws"
    $env:AGENTOS_KMS_KEY_ID = "<your-key-arn>"
    agentos serve --project my-project
    ```

If your master key comes from the variable `AGENTOS_MASTER_KEY`, remove that variable yourself; AgentOS cannot.

**To go back:** stop AgentOS and run `agentos kms migrate --project my-project --to local`, then unset the two variables.

## Rotate

After you rotated the key at the provider, rewrap the data keys. AgentOS can keep running and no stored data is
re-encrypted.

- **UI:** **Settings → Key management** → **Rotate (rewrap data keys)**.
- **CLI:**

    ```powershell
    agentos kms rotate --project my-project
    ```

The old wrapped versions are kept. When everything works, remove them:

```powershell
agentos kms rotate --project my-project --purge-retired
```

## Check that it works

- `agentos kms status --project my-project` shows the provider, the key and `"health": "ok"`. It never prints key
  material.
- **Settings → Key management** shows **Mode** "External key manager" and **Health** "OK".
- A flow that uses a stored secret still works.
- Run the scripted example (needs `moto[kms]`, an emulator), from the repository root:

    ```powershell
    .\venv\Scripts\python.exe examples\usecases\33-kms\run.py
    ```

## Limits

- **If the KMS is unreachable,** requests that need a key fail once the cached copy expires. AgentOS does not fall back
  silently.
- **Removing AgentOS's access** takes effect only when the cached data keys expire (`AGENTOS_KMS_CACHE_TTL_S`).
- Someone who controls the running server can still use the keys while it has access. A KMS limits this in time and
  records the use at the provider.
- Rotation changes the wrapping, not the data keys. Re-encrypting a workspace under a new data key is not available.
- `agentos backup --include-master-key` is refused in KMS mode. Restoring such a backup needs access to the KMS key.

General security limits: [Known limitations](../KNOWN_LIMITATIONS.md). On Kubernetes: [Helm chart](../KUBERNETES.md).
Example: [use case 33](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/33-kms/README.md). Test
evidence: [6.6a](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/6.6a.md).
