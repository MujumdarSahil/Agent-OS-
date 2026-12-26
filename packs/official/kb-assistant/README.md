# Knowledge Base Assistant (`kb-assistant`)

## What it does
Provides internal Q&A with document citations over the pack's bundled knowledge base (`pack-kb-assistant`):
1. Accepts an internal user's query (`question`).
2. Searches `pack-kb-assistant` via `knowledge_search` (`search`, `top_k: 5`).
3. Combines the question and retrieved chunks (`combine`) and produces a cited answer (`answer`) using `templates/answer.md`.
4. Contains **no external sinks** (`send_email`, `send_slack`, `http_request`, or `github_issue`), so answers stay strictly inside the internal run output.

## Required secrets, connections, and policy proposals
- **Secrets:** none.
- **Connections & scopes:** none.
- **Policy proposals:** none. (At install time, choose the KB confidentiality—default `internal`—in the install dialog; the installer creates `pack-kb-assistant` with `allowed_flows: ["kb_assistant"]`.)

## Models
- `kb_assistant.answer`: any enabled model (`local-only ok`; if you set the KB confidentiality to `secret`, T-13 restricts `answer` to local models only).

## What needs approval
- Nothing at runtime (no external sinks or policy proposals). Choose KB confidentiality on install.
