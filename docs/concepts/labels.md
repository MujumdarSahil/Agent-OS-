# Labels

Every value in a running flow carries a **label** with three parts:

| Part | Values | Meaning |
| --- | --- | --- |
| Integrity | `trusted` / `untrusted` | Could an attacker have written this value? |
| Confidentiality | `public` < `internal` < `confidential` < `secret` | Who may see it, and where it may be sent. |
| Provenance | source node run IDs and event sequence numbers | Exactly which steps and events the value came from. |

![Diagram: values from webhooks, emails, web pages and tools are untrusted; a model output inherits the most restrictive label of its inputs](../assets/diagrams/labels.svg)

## Where untrusted data comes from

These sources are **untrusted** by default: webhook bodies, HTTP responses, emails (inbox triggers), files from
outside, knowledge-base passages, and the output of every tool and MCP server.

Values the **flow author pins** in the editor (for example `to = oncall@corp.local`) are trusted, because the
author is not the attacker.

## The join rule for models

A model's output gets the **join** of its inputs: the least trusted integrity and the highest confidentiality of
everything it read. A model that read only pinned instructions produces trusted output. A model that read one
untrusted email produces untrusted output, however reasonable the answer looks. Model output is *not* untrusted by
default; it is exactly as trusted as what went in.

## Why this matters

Labels make prompt injection a data-flow question instead of a model-behaviour question. It does not matter whether
the model followed the attacker's instruction: anything it wrote after reading the attacker's text is untrusted,
and the [sinks](sinks.md) refuse to let untrusted values choose where data goes.

## Where to see labels

- **Run panel → node inspector:** every input and output shows `trusted` / `UNTRUSTED` and its confidentiality.
- **Approval cards:** every argument shows its label and provenance.
- **Security log:** every blocked call names the label that caused the block and where the data came from.
