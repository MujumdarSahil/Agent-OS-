# Upgrade

1. **Back up first** ([Back up and restore](backups.md)), including the master key.
2. **Check the instance:**

    ```bash
    agentos doctor --project my-project
    ```

3. **Install the new version** (`pip install -U agentos-secure`, `git pull` for a source install, or
   `docker compose -f deploy/docker-compose.yml pull agentos`).
4. **Preview the schema migrations**, then apply them:

    ```bash
    agentos migrate --project my-project --dry-run
    agentos migrate --project my-project
    ```

    - File mode: if you skip this, the server backs up automatically under `<project>/.agentos/backups/` and migrates
      on start.
    - Mongo mode: the server **refuses to start** while migrations are pending.

5. **Start** the server and run `agentos audit verify --project my-project` to confirm the audit chain.

Docker Compose, in one go:

```bash
docker compose -f deploy/docker-compose.yml exec agentos agentos backup --out /data/agentos/pre-upgrade.tar.gz
docker compose -f deploy/docker-compose.yml pull agentos
docker compose -f deploy/docker-compose.yml run --rm agentos agentos migrate
docker compose -f deploy/docker-compose.yml up -d --wait
```

Coming from AgentOS 1.x? See [Migration from v1](../migration-v1.md). Verify a downloaded release before you install
it: [Verify a release](../VERIFY_RELEASE.md).
