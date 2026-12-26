# Concepts in plain language

AgentOS protects a workflow with five ideas. Each page below explains one, with a picture.

| Idea | One sentence |
| --- | --- |
| [Labels](labels.md) | Every value remembers where it came from and whether it can be trusted. |
| [Sinks](sinks.md) | Steps that send, write, delete or run code check the labels of their arguments before they act. |
| [Approvals](approvals.md) | A person can release one exact call, seeing which values are untrusted. |
| [Declassification](declassification.md) | Only small, checkable values (a category, yes/no, a number in a range) can become trusted again. |
| [Environments](environments.md) | Published versions go to staging first, where sends are simulated, then to production. |

## The threat model in one paragraph

The attacker controls **content**: the text of an email, a webhook body, a web page, a document in a knowledge base,
the output of a tool or an MCP server. The attacker does **not** control the model provider, the AgentOS server or an
admin account. AgentOS therefore does not try to make the model un-foolable. It makes sure that whatever a fooled model
says cannot pick a recipient, a URL, a repository or a destructive action. The full threat model is in
[Threat model](../THREAT_MODEL.md); what is not covered is in [Known limitations](../KNOWN_LIMITATIONS.md).

## Two checks, same rules

1. **At publish (static check).** When you click Publish, AgentOS follows every path from every source to every sink
   in the flow graph and refuses the publish if untrusted data could reach an argument that must be trusted. The
   editor highlights the path and offers fixes (pin the value, add an approval, use an allowlist).
2. **At run time (monitor).** Every value carries its label while the flow runs. Before a sink step acts, the tool
   proxy checks the actual labels again. A flow that passed publish under an old policy is still blocked if the
   policy got stricter.
