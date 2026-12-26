# Error messages

The 20 most common failures, as the web UI now shows them: **what happened**, **what to do**, and then the server's
own message in parentheses. The server's status codes, error text and checks are unchanged; only guidance is added
(`ui/src/api/errorHelp.ts`, same IDs as below).

| ID | When you see it | What happened | What to do |
| --- | --- | --- | --- |
| E01 | No answer from the server | Could not reach the AgentOS server. | Check that the backend is running (`agentos serve` or uvicorn) and that you opened the address it printed. |
| E02 | HTTP 401 | You are not signed in, or your session ended (12 h idle, 7 days at most, logout or password change). | Sign in again. Scripts: check the API token. |
| E03 | 403 "requires the … permission" | Your role does not allow this action. | Ask an admin to change your role in **Settings → Users**, or ask someone with that role. |
| E04 | 403 "CSRF check failed" | The request came without this page's security header (often an old browser tab). | Reload the page. Scripts should use an API token instead of a browser session. |
| E05 | HTTP 422 | Some fields are missing or have the wrong format. | Check the fields you filled in and try again. |
| E06 | 429 "Too many failed logins" | Several wrong passwords were tried for this username from your address. | Wait the number of seconds shown, then sign in again. |
| E07 | 400 "Invalid Host header" | The server only answers on `localhost` / `127.0.0.1` (DNS-rebinding protection). | Open the address the server printed, not a LAN IP or another hostname. |
| E08 | 409 "already exists" | Something with this name or id already exists. | Pick another name, or open the existing item. |
| E09 | HTTP 404 | The item does not exist any more (deleted, or an old link). | Go back to the list and refresh it. |
| E10 | "the legacy local token has none" | The legacy local token has no user account, so this cannot be saved for it. | Sign in with a user account (**Settings → Users**). |
| E11 | "Budget or run limit exceeded" | A budget or per-run limit stopped the model call before it was made. | An admin can raise the limit under **Watch → Metrics**; otherwise wait for the next budget period. |
| E12 | Any "sandbox" refusal | No code sandbox is available, so code tools refuse to run. | Start Docker, or run `agentos sandbox install-wasm`, then check **Settings → Sandbox**. |
| E13 | "All providers in fallback chain failed" | Every model in the fallback chain failed or is cooling down. | Check keys under **Models & keys** and provider health on the Overview; retry after the cooldown. |
| E14 | "approval link is invalid, already used or expired" | The approval was already decided, or its link is invalid or expired. | Open **Work → Approvals** to see whether anything is still waiting. |
| E15 | HTTP 413 | The upload is larger than the server accepts. | Use a smaller file (knowledge-base documents: up to 20 MB each). |
| E16 | HTTP 503 | This feature is not set up on this server. | Ask an admin to configure it; the docs page for the feature lists what it needs. |
| E17 | Any "untrusted" refusal | A sink rule refused this: untrusted data would decide where data goes. | Pin the value, add an approval before the step, or use an admin allowlist. See [Sinks](concepts/sinks.md). |
| E18 | Any "offline mode" refusal | Offline mode refuses calls to public addresses. | Use a local model or service, or ask an admin to turn offline mode off. |
| E19 | Allowlist / private address refusals | The destination is not on the admin's allowlist, or it is a private or cloud-metadata address. | Ask an admin to add the host to the allowlist. Private and metadata addresses are always refused. |
| E20 | HTTP 500 / 502 / 504 | Something went wrong inside the server. | Try again. If it repeats, check the server log and open a bug report. |

## Publish refused

A refused publish is not an error message but a list of violations in the flow editor. Each one names the node, the
argument and the path from the untrusted source, in plain words, with one-click fixes. See
[Sinks](concepts/sinks.md) and the [Node types reference](reference/nodes.md).

## Not covered here

Messages that appear only in the CLI or the server log keep their original wording. Messages that a page builds
itself, outside the shared API error helper (for example the login form and the notification channel test result),
are unchanged.
