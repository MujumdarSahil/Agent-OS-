# Quickstart: your first safe flow in 10 minutes

This runs AgentOS in **MOCK mode**: no API keys, no cost, a scripted model, and emails that are never sent. You will
publish a safe flow, see an approval, then watch AgentOS refuse an unsafe version of the same flow.

You need Python 3.11, Node.js 20.19+ (or 22.12+) and Git.

## 1. Install (3 commands)

```bash
git clone -b 2.0 https://github.com/MujumdarSahil/Agent-OS-.git agentos && cd agentos
python -m venv venv && ./venv/bin/python -m pip install -e .      # Windows: .\venv\Scripts\python.exe -m pip install -e .
cd ui && npm install && cd ..
```

## 2. Start the backend and the UI (2 minutes)

Terminal 1, the backend. `AGENTOS_MOCK_LLM=1` turns on the scripted model, `AGENTOS_INPROCESS_WORKER=1` lets runs
started from the UI execute, and `AGENTOS_INTERNAL_DOMAINS=corp.local` trusts `corp.local` as an internal email domain
for the examples (no domain is trusted by default).

Windows PowerShell:

```powershell
$env:AGENTOS_MOCK_LLM = "1"
$env:AGENTOS_INPROCESS_WORKER = "1"
$env:AGENTOS_INTERNAL_DOMAINS = "corp.local"
$env:AGENTOS_PROJECT = "demo"
.\venv\Scripts\python.exe -m uvicorn agentos_server.app:create_app --factory --host 127.0.0.1 --port 8000
```

macOS / Linux:

```bash
export AGENTOS_MOCK_LLM=1 AGENTOS_INPROCESS_WORKER=1 AGENTOS_INTERNAL_DOMAINS=corp.local AGENTOS_PROJECT=demo
./venv/bin/python -m uvicorn agentos_server.app:create_app --factory --host 127.0.0.1 --port 8000
```

Terminal 2, the UI:

```bash
cd ui
npm run dev
```

Open <http://localhost:5173/>. On the first start the **setup page** asks for the local API token (the backend prints
where it is stored) and creates the first admin account. You can also run `agentos users create-admin` instead.
After that, sign in with that username and password; no authenticator app is needed unless an admin requires one
([Users, sign-up and sign-in](../how-to/users-and-sign-up.md)).

After you log in, the **Getting started** checklist on the Overview page walks you through the same steps as this
page and remembers your progress.

## 3. Build and publish a safe flow (3 minutes)

1. **Build → Flows → + New flow → Build visually.**
2. Add a **Webhook trigger**, an **LLM** step that summarises the incoming text, and a **Send email** step.
3. In **Send email**, *pin* the recipient: type `oncall@corp.local` into `to`. A pinned value is written by you, the
   flow author, so it is **trusted**. Connect the LLM output to `body`.
4. Click **Publish**. The static security check passes: the body is untrusted (it came from a webhook through a
   model), but every recipient is internal, which the `send_email` rule allows.

The full click-by-click walkthrough is
[use case 05](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/05-visual-builder/README.md).

## 4. Add an approval (2 minutes)

Insert an **Approval** step before **Send email** and publish again. Click **▶ Run**, enter some text, and the run
stops at the approval. The card shows the exact values that will be sent: `to` marked `trusted` (pinned) and `body`
marked `UNTRUSTED`. **Approve these values** sends (in MOCK mode, to a fake sender); **Reject** sends nothing.

## 5. Watch AgentOS refuse an unsafe flow (2 minutes)

Remove the pinned recipient and instead connect the webhook data to `to`. Click **Publish**. The editor says
**Publish refused** and highlights the path: the recipient would come from untrusted webhook data, so an attacker
who controls the webhook body could choose who receives the email. The same rule is enforced again at run time.

![The editor refusing to publish a flow whose recipient comes from webhook data](../images/publish-refused.png)

## Next

- Read the [concepts](../concepts/index.md) in plain language.
- Use a real model: add a key under **Connect → Models & keys**, then restart the backend without `AGENTOS_MOCK_LLM`.
  Real model calls cost money with your provider and are not part of the automated checks.
- Install a ready-made workflow: [Install a pack](../how-to/packs.md).
- Stop everything with Ctrl+C in both terminals.
