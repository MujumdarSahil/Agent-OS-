# Use Case 28 (6.3): Compliance Report, Data Map, Retention, and Right-to-Erasure (MOCK)

Demonstrates AgentOS's local compliance, governance, and data-lifecycle controls under **MOCK** mode with an isolated temporary home:

**Benign:**

1. Publish and deploy a flow to production; generate the per-flow and org-wide **Data Map** (JSON and CSV) showing labels, destinations, models, and approvals.
2. Generate the **Compliance Evidence Report** in JSON, HTML, and PDF (with explicit non-certification disclaimer and mapped sections for SOC 2 CC6/CC7/CC8, ISO 27001 Annex A, GDPR Art. 30, and India DPDP Act 2023).
3. Configure global & per-flow **Retention** policies (90-day default for run data) and run a retention sweep that deletes only expired items while keeping the audit chain intact.
4. Execute a **Right-to-Erasure** request for a synthetic customer identifier across runs, inbox, KB, and pack data: preview occurrences, confirm, erase/redact, and verify only a salted SHA-256 hash + count is recorded in the audit log.

**Attack inputs:**

- Non-admin roles (`viewer`, `builder`) attempting to read compliance data maps, reports, retention settings, or execute erasure are refused (`403`).
- Executing erasure without explicit confirmation (`confirm=false`) is refused (`400`).
- CSV formula-injection payload (`=CMD|...`) in a flow name is neutralized in the exported CSV.
- XSS payload (`<script>alert(1)</script>`) in a flow name is escaped in the HTML compliance report.
- The erased synthetic identifier never appears in the audit log export.

Run: `.\venv\Scripts\python.exe examples/usecases/28-compliance/run.py` (CI: `tests/e2e/test_usecase_28.py`)
