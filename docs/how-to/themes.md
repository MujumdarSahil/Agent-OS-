# Choose a UI theme

Each user picks how AgentOS looks in **Settings > Appearance**. The choice applies at once, is saved for your user, and
follows you to other browsers and workspaces.

| Theme | Look |
|---|---|
| Classic | The standard dark look. The default. |
| Red Ops | Red on black, monospace headings, optional screen effects. |

A theme changes appearance only. It never changes a label, a check, a permission or an API response.

## Effects

Effects apply to Red Ops only.

| Level | What you see |
|---|---|
| Full | Colours, glow and scanlines, plus code rain, a title glitch, a blinking cursor, a rare soft flicker, the event ticker, and a short intro when you switch to the theme |
| Subtle | Colours, glow and scanlines. Nothing moves. |
| Off | Colours only |

- If your system asks for **reduced motion**, nothing moves, whatever level you chose.
- The flow editor and the page an approval email links to never go above Subtle.
- The intro takes at most 2.5 seconds. Press Esc or click to skip it. Its lines are decoration, not a status check: for
  the real state, use the Overview, the Audit log and `agentos doctor`.

## Reading security labels in Red Ops

Red is the theme's brand colour, so red alone never means danger. Every label keeps its text and has its own shape:

| Label | Style |
|---|---|
| `UNTRUSTED` | Amber, dashed border, diagonal stripes, warning icon |
| `trusted` | Cyan, lock icon |
| `BLOCKED` | Filled red, white text, icon |

Approval cards, labelled values and dialogs are opaque, never animated, and sit above every effect. The **Approve**
button is teal.

## The event ticker

At the Full level, a thin line under the page header shows recent real events:

- Everyone who can read the Overview sees blocked calls and waiting approvals from the last 24 hours.
- Admins also see refused publishes and the result of the audit chain check.

It shows the kind of event, its ids and the time. It never shows a reason or a payload. It is hidden when there is
nothing to show or you may not read the events. It loads with the page and does not poll by itself.

## API

`GET /api/v2/me/preferences` returns your theme, your effects level and the themes this server offers. `PUT` saves one
or both:

```json
{"theme": "redops", "effects": "subtle"}
```

The user always comes from your session or token. Unknown themes, effects levels or fields are refused with 422, and a
body over 1 KB with 413. The legacy local token has no user: `GET` returns the defaults and `PUT` is refused.

## Add a theme

For developers. A theme is one CSS block and one list entry:

1. Copy the `[data-theme="redops"]` token block in `ui/src/theme/redops.css`, give it your theme id and set every token.
   Load it from a CSS file imported in `ui/src/main.tsx`, or add it to an existing one.
2. Add the theme to `THEMES` in `agentos/builder/preferences.py`.

The picker, the preview, validation and the security label styles then work by themselves. `ui/e2e/theme.spec.ts` fails
if the block misses a token or if the list and the CSS do not match. Keep text at WCAG AA contrast (4.5:1), and keep
`UNTRUSTED`, `trusted` and `BLOCKED` clearly different from each other and from your brand colour.
