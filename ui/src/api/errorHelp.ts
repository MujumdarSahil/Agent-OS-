// 5.7b: the 20 most common failures, reworded as "what happened / what to do".
// The server's own message is kept verbatim at the end (status codes, error codes and checks are unchanged); this
// only adds guidance. Keep in step with docs/ERROR_MESSAGES.md (same IDs E01-E20).

export interface ErrorHelp {
  id: string
  happened: string
  todo: string
}

interface Rule extends ErrorHelp {
  status?: number[]
  pattern?: RegExp
  network?: boolean
}

// First match wins: specific text patterns before generic status codes.
const RULES: Rule[] = [
  { id: 'E01', network: true, happened: 'Could not reach the AgentOS server.',
    todo: 'Check that the backend is running (agentos serve or uvicorn) and that you opened the address it printed.' },
  { id: 'E06', status: [429], pattern: /too many failed logins/i,
    happened: 'Several wrong passwords were tried for this username from your address.',
    todo: 'Wait the number of seconds shown, then sign in again.' },
  { id: 'E04', status: [403], pattern: /csrf/i,
    happened: "The request came without this page's security header (often an old browser tab).",
    todo: 'Reload the page and try again. Scripts should use an API token instead of a browser session.' },
  { id: 'E03', status: [403], pattern: /requires the .* permission/i,
    happened: 'Your role does not allow this action.',
    todo: 'Ask an admin to change your role in Settings → Users, or ask someone with that role to do it.' },
  { id: 'E10', pattern: /legacy local token has none/i,
    happened: 'The legacy local token has no user account, so this cannot be saved for it.',
    todo: 'Sign in with a user account (Settings → Users) to do this.' },
  { id: 'E07', status: [400], pattern: /invalid host header/i,
    happened: 'The server only answers on localhost / 127.0.0.1 (DNS-rebinding protection).',
    todo: 'Open the address the server printed (for example http://localhost:5173 in development), not a LAN IP or another hostname.' },
  { id: 'E14', pattern: /approval link is invalid|already decided|already used or expired/i,
    happened: 'This approval was already decided, or its link is invalid or expired.',
    todo: 'Open Work → Approvals to see whether anything is still waiting.' },
  { id: 'E11', pattern: /budget or run limit|budget.*exceeded|run limit/i,
    happened: 'A budget or per-run limit stopped the model call before it was made.',
    todo: 'An admin can raise the limit under Watch → Metrics; otherwise wait for the next budget period.' },
  { id: 'E12', pattern: /sandbox/i,
    happened: 'No code sandbox is available, so code tools refuse to run.',
    todo: 'Start Docker, or install the wasm sandbox (agentos sandbox install-wasm), then check Settings → Sandbox.' },
  { id: 'E13', pattern: /all providers in fallback chain failed|no provider/i,
    happened: 'Every model in the fallback chain failed or is cooling down.',
    todo: 'Check the keys under Models & keys and provider health on the Overview, then retry after the cooldown.' },
  { id: 'E17', pattern: /untrusted/i,
    happened: 'A sink rule refused this: untrusted data would decide where data goes.',
    todo: 'Pin the value in the flow, add an approval before the step, or use an admin allowlist (docs: Concepts → Sinks).' },
  { id: 'E18', pattern: /offline mode/i,
    happened: 'Offline mode refuses calls to public addresses.',
    todo: 'Use a local model or service, or ask an admin to turn offline mode off in Settings.' },
  { id: 'E19', pattern: /allowlist|private address|metadata address|not allowed to reach/i,
    happened: "The destination is not on the admin's allowlist, or it is a private or cloud-metadata address.",
    todo: 'Ask an admin to add the host to the allowlist. Private and metadata addresses are always refused.' },
  { id: 'E02', status: [401],
    happened: 'You are not signed in, or your session ended (12 h idle, 7 days at most, logout or password change).',
    todo: 'Sign in again. Scripts: check the API token.' },
  { id: 'E08', status: [409], pattern: /already exists/i,
    happened: 'Something with this name or id already exists.',
    todo: 'Pick another name, or open the existing item.' },
  { id: 'E09', status: [404],
    happened: 'This item does not exist any more (deleted, or an old link).',
    todo: 'Go back to the list and refresh it.' },
  { id: 'E15', status: [413],
    happened: 'The upload is larger than the server accepts.',
    todo: 'Use a smaller file (knowledge-base documents: up to 20 MB each).' },
  { id: 'E16', status: [503],
    happened: 'This feature is not set up on this server.',
    todo: 'Ask an admin to configure it; the docs page for the feature lists what it needs.' },
  { id: 'E05', status: [422],
    happened: 'Some fields are missing or have the wrong format.',
    todo: 'Check the fields you filled in and try again.' },
  { id: 'E20', status: [500, 502, 504],
    happened: 'Something went wrong inside the server.',
    todo: 'Try again. If it repeats, check the server log and report it with the bug report template.' },
]

export const ERROR_HELP: readonly ErrorHelp[] = RULES.map(({ id, happened, todo }) => ({ id, happened, todo }))

export function findErrorHelp(message: string, status?: number, network = false): ErrorHelp | undefined {
  return RULES.find(r => {
    if (r.network) return network
    const statusOk = r.status ? status !== undefined && r.status.includes(status) : true
    const textOk = r.pattern ? r.pattern.test(message) : true
    // a text pattern alone is enough when no status is known (errors thrown inside the page)
    if (r.pattern && r.status) return textOk && (statusOk || status === undefined)
    return statusOk && textOk
  })
}

export function withHelp(message: string, status?: number, network = false): string {
  const h = findErrorHelp(message, status, network)
  if (!h) return message
  const original = message && message !== h.happened ? ` (${message})` : ''
  return `${h.happened} What to do: ${h.todo}${original}`
}
