# Meeting Notes to Tasks (`meeting-notes-to-tasks`)

## What it does
Turns uploaded meeting notes into structured action items and emails an allowlisted internal team after human approval:
1. Receives uploaded notes (`upload`).
2. Extracts constrained fields via `quarantined_extraction` (`extract`: `priority` enum, `due_date` `iso_date`, `action_count` `int_range` 1..20, `owner_team` allowlist `task_owners`).
3. Re-validates `owner_team` through `validator` (`validate_owner`, `field_type: "allowlist"`, `allowlist_name: "task_owners"`) to produce the `TRUSTED` email recipient (`to`).
4. Formats the action items (`format_tasks`, untrusted) using `templates/tasks.md` and pauses at `approve_send` before emailing `send_tasks`.

## Required secrets, connections, and policy proposals
- **Secrets:** none.
- **Connections & scopes:** none.
- **Policy proposals (pending until admin approval):**
  - `allowlist[task_owners]`: `eng-leads@corp.local`
  - `allowlist[task_owners]`: `pm-team@corp.local`
  - `internal_domain`: `corp.local`

## Models
- `meeting_notes_to_tasks.format_tasks`: any enabled model (`local-only ok`).

## What needs approval
- **Admin approval at install/setup:** the `task_owners` allowlist entries and `corp.local` internal domain.
- **Human approval at runtime:** `approve_send` before `send_tasks` sends any email.
