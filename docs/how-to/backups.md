# Back up and restore

## Back up

```bash
agentos backup --project my-project --out agentos-backup.tar.gz
```

- Included: `agentos.config.yaml`, `.agentos/` (flows, runs, events, knowledge bases, audit log and anchor), the
  encrypted vault, and AgentOS's own v1 folders.
- Never included: `.env*`, `.git/`, virtual environments, `node_modules/`, key files, unrelated files.
- **The vault master key is not included by default.** Back it up separately, or bundle it inside a
  passphrase-encrypted archive:

```bash
agentos backup --project my-project --out agentos-backup.enc --include-master-key
```

Every archive's manifest is signed with a key derived from your master key.

## Restore

```bash
agentos restore agentos-backup.tar.gz --project restored-project
```

Restore checks every checksum and the manifest signature **before writing anything**, refuses path-traversal entries,
refuses to overwrite a non-empty folder unless you pass `--force`, and even then moves the old project to
`<target>.pre-restore-<timestamp>` instead of deleting it. In File mode the restore is all-or-nothing.

Docker Compose:

```bash
docker compose -f deploy/docker-compose.yml exec agentos agentos backup --out /data/agentos/backup.tar.gz
```

All options and the Mongo-mode caveats: [Install, upgrade, backup](../getting-started/install.md) and the
[CLI reference](../reference/cli.md).
