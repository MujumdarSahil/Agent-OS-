# Declassification

Sometimes a flow must act on untrusted input: route a suspicious email, file a ticket with the right priority.
**Declassification** turns *part* of an untrusted value into a trusted one, under strict conditions.

![Diagram: quarantined extraction turns a suspicious email into a trusted enum verdict, while free-text summary stays untrusted](../assets/diagrams/declassification.svg)

## Only three steps can declassify

| Step | What it does |
| --- | --- |
| `approval` | A person releases one exact call (see [Approvals](approvals.md)). |
| `validator` | Checks a value against a constraint and upgrades its integrity only if the value is constrained. |
| `quarantined_extraction` | One model call reads the untrusted input and may output **only** constrained fields. |

## Constrained means small and checkable

A validator or extraction can make a value trusted only if it is one of:

- an **enum** (one of a fixed list, such as `phishing | suspicious | safe`),
- a **bool** (yes / no),
- a **bounded number** (for example an integer from 0 to 10),
- an **allowlist match** (exactly one entry of an admin-approved list),
- a **verified signature**.

**Free text stays untrusted, even after it passes a schema.** A summary that matches "string, max 500 characters"
can still contain an attacker's instruction or address, so no validator upgrades it.

## Why this is sound

An attacker who controls the email can at most choose *which* allowed value comes out, for example make a safe email
look like phishing. They cannot invent a new recipient, URL or command, because those are not in the allowed set.
Design such flows so that the worst wrong choice is acceptable (for example, a false "phishing" verdict only opens
a ticket for a human).

## Who can create declassification policy

Only admins can create declassification policies, allowlists or trusted-tool flags, and every change is audited.
A pack can *propose* them; proposals stay inactive until an admin approves each one.
