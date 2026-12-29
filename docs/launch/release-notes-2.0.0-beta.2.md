# AgentOS 2.0.0-beta.2: release notes

> Version `2.0.0b2` (PEP 440 spelling of 2.0.0-beta.2), tag `v2.0.0b2`. The signed release workflow publishes the
> wheel, sdist, container image, SBOMs and provenance when the owner pushes the tag, then the package to PyPI after the
> owner approves it. Everything below comes from [CHANGELOG.md](../../CHANGELOG.md) (`[2.0.0b2]`).

The second beta fixes the first sign-in and makes AgentOS easier to share with other people.

## Install or upgrade

```powershell
pip install --upgrade --pre agentos-secure
```

The package is **`agentos-secure`**; you still `import agentos` and run `agentos`. Do **not** `pip install agentos`:
that name belongs to an unrelated project. To stay on the first beta: `pip install agentos-secure==2.0.0b1`.

## What changed

- **Sign in with your username and password.** In 2.0.0b1 every admin had to set up an authenticator app at the first
  sign-in, and the docs did not say so. Two-step sign-in (MFA) is now optional; an admin can require it for all admins
  with one switch, and `AGENTOS_REQUIRE_ADMIN_MFA=1` forces it on a server. Break-glass accounts always need MFA.
  This is a deliberate trade-off, recorded as A1 in [Known limitations](../KNOWN_LIMITATIONS.md).
- **People can request an account.** When an admin turns sign-up on, the sign-in page offers **Create an account**.
  A request has no access until an admin approves it and picks its role. It cannot choose its own role or email.
  See [Users, sign-up and sign-in](../how-to/users-and-sign-up.md).
- **UI themes:** Classic (default) and Red Ops, with an effects level, per user in **Settings → Appearance**. A theme
  changes appearance only. See [Choose a UI theme](../how-to/themes.md).
- **User guides** for company rules, PII, compliance, enterprise sign-in, workspaces, external key managers and
  server mode, and a **public docs site**: <https://mujumdarsahil.github.io/Agent-OS-/>.
- **Fixes:** install hints now name `agentos-secure`; a better PyPI page with links to the repository and docs;
  "Cite this repository" on GitHub.

## Upgrading from 2.0.0b1

- No data migration is needed.
- Admins who already set up MFA keep using it (an enrolled account always asks for its code). Anyone can turn MFA off
  for their own account in **Settings → Two-step sign-in (MFA)**, unless MFA is required for them.
- If you relied on mandatory admin MFA, set `AGENTOS_REQUIRE_ADMIN_MFA=1` or tick **Require two-step sign-in (MFA) for
  admins** in **Settings → Sign-up and sign-in**.

## Verification status

Same as 2.0.0b1 unless noted: see [feature status and limits](../feature-status.md). The new sign-up and sign-in
features are tested in MOCK mode through the real app, in a real browser (Playwright) and in
[use case 39](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/39-sign-up-approval/README.md);
evidence: [docs/evidence/login-signup.md](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/docs/evidence/login-signup.md).

## Feedback

Open an [issue](https://github.com/MujumdarSahil/Agent-OS-/issues) or start a
[discussion](https://github.com/MujumdarSahil/Agent-OS-/discussions).
