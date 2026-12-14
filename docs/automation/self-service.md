# Self Service (in review)

::: warning Not on main yet
Self Service, user prompts with deferral, and the `user.settings` domain are written and wait in [PR #11](https://github.com/mr-mish/linux-mdm/pull/11) (phase 3b of the Jamf parity plan). Nothing on this page works on a server built from `main` until that pull request is merged. This page describes the pull request so you can plan with it; it will be updated when it merges.
:::

## What it adds

Self Service lets people on a device install approved software and settings, and run fixes, without an admin, the way Jamf Self Service does on a Mac.

### Self Service policies and profiles

- Policies and profiles get an optional `self_service` block: a name, description, category and button label. It is the same in YAML, the API and the console editors.
- A **Self Service policy** needs no other trigger. Running it from Self Service ignores its frequency and day, hour and network limits, but respects its active dates. Its runs show the trigger `self_service` in the run log.
- A **Self Service profile** reaches a device only after a user there installs it, and they can remove it again. The device page shows what is installed and by whom. (New table, migration `0008_self_service.sql`.)

### On the device

- `mdm-agent self-service [open|list|run|install|remove]` for the terminal.
- A desktop launcher, **linux-mdm Self Service**, that opens a local page on `127.0.0.1` behind a one-time link, a session cookie, a CSRF token and Host and Origin checks.
- Both talk to the agent over `/run/linux-mdm/self-service.sock`, which identifies the calling user with `SO_PEERCRED`.

### User prompts with deferral

```yaml
user_interaction:
  message: "Updates are ready. Your browser will close."
  defer_hours: 24          # 0 to 720
  finish_message: "All done, thanks!"
```

Before a policy runs, the logged-in desktop user is asked (zenity, or kdialog on KDE). **Later** asks again an hour afterwards, until the deadline; then the policy runs with a notice. With no desktop session it runs straight away. The finish message is a notification after a successful run.

## User settings

A new domain, `user.settings`, manages things in **each user's own space** rather than system-wide:

- **Files in every user's home folder** (users with UID 1000–59999, a login shell and an existing home), owned by that user.
- **GNOME keys in each user's own dconf database**, set through their session bus.
- Each entry is either **set once** (the user can change it afterwards) or **enforced**.

Home folders belong to users, so the agent walks them carefully: one folder at a time with `openat` and `O_NOFOLLOW`, never blocking on FIFOs, and refusing files with extra hard links, so a user can't redirect the agent to system files or get their contents copied back. Removal puts replaced files back and deletes created ones, unless the user changed them; GNOME values stay as the user's own. The agent re-checks profiles when a new login session appears.

**Unit change:** the PR removes `ProtectHome=read-only` from `mdm-agent.service`, because writing to `/home` needs it gone. Review that trade-off before merging.

## When it merges

- Bump: the PR moves `VERSION` to 0.10.0, which `main` has long passed; it needs a new version and migration number when it is brought up to date.
- This page, the [restriction catalog](../configuration/restrictions.md), [Policies](./policies.md) and [The agent](../devices/agent.md) get the details, and the [restriction reference](../reference/restrictions.md) picks up `user.settings` by itself (it is generated from the catalog).
