# FAQ

## Does AgentOS stop prompt injection?

It stops prompt injection from **doing** the things that matter: choosing who receives data, which URL is called,
which repository is written or whether a destructive action runs. It does not stop a model from being fooled. A fooled
model can still choose among allowed options or write misleading text. See [Security model](security/model.md).

## Why was my flow refused at publish?

Untrusted data could reach an argument that must be trusted. The editor names the path and the rule and offers a fix
(pin the value, add an approval, use an allowlist, or extract a constrained value). See [Sinks](concepts/sinks.md).

## Isn't a model's own output trusted?

Only if everything the model read was trusted. Its output gets the most restrictive label of its inputs
([Labels](concepts/labels.md)).

## Can a validator make free text trusted?

No. Validators upgrade only constrained values: enum, bool, bounded number, allowlist match, verified signature.
Free text stays untrusted even after it passes a schema ([Declassification](concepts/declassification.md)).

## Do I need an API key to try it?

No. `AGENTOS_MOCK_LLM=1` runs a scripted model with no cost and no network calls to model providers
([Quickstart](getting-started/quickstart.md)).

## Which models does it support?

Any model LiteLLM supports, with a fallback order across providers and keys stored in the encrypted vault. Local
models (Ollama, LM Studio, llama.cpp) work in offline mode; `secret` data only goes to models verified as local.

## Does it work offline?

Yes, with `AGENTOS_OFFLINE=1` and a local model server: public egress is refused. Since 5.7a, flows reach a loopback
or private host only when an admin puts it on `security.http_allowlist` (an entry may name one port, for example
`127.0.0.1:8080`).

## Is it production-ready?

2.0 is a **beta**. Features are verified by automated tests in MOCK mode; real Gmail, Slack, Outlook and GitHub
endpoints have not been run in the automated checks. Read [Known limitations](KNOWN_LIMITATIONS.md) before
deploying.

## Is there telemetry?

AgentOS sends no usage telemetry by default: CrewAI's telemetry is turned off unless you set
`CREWAI_DISABLE_TELEMETRY=false`. OpenTelemetry export is opt-in and never includes prompts, outputs or credentials
([Observability](observability.md)). Outside offline mode, LiteLLM may download its public model price table. This
docs site has no analytics.

## Where do I report a bug or ask for a feature?

Open a GitHub issue with the bug report, feature request or feedback template. Report vulnerabilities privately
as described in [SECURITY.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/SECURITY.md).
