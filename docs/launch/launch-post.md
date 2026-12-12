# Short launch post (draft)

*For a social post or a forum. About 120 words. Numbers are MOCK; the link explains the method.*

---

**AgentOS 2.0 beta is out: agent workflows that do not trust what they read.**

Agents read email, web pages and tool output, and any of it can carry an injected instruction. AgentOS does not try
to make the model refuse. Instead, every value carries a security label, and untrusted data can never choose who gets
an email, which URL is called or whether a destructive step runs. Unsafe flows are refused at publish time and blocked
again at run time. When a person should decide, the approval shows the exact call.

On our 259-case injection benchmark (MOCK, a model that always obeys the attacker), attack success drops from 45.9%
to 0.0%.

Try it in MOCK mode with no keys and no cost:
https://github.com/MujumdarSahil/Agent-OS-/tree/2.0

Beta: feedback and bug reports are very welcome.
