# Working on the docs

This site is built with [VitePress](https://vitepress.dev) from the Markdown files in `docs/`. Every page has an "Edit this page" link at the bottom that opens the file on GitHub.

## Preview locally

Needs Node 20 or newer.

```sh
make docs-serve        # live preview on http://localhost:5173, reloads as you edit
make docs              # static site in docs/.vitepress/dist
```

Or by hand: `cd docs && npm ci && npm run dev`. To build for a sub-path (for example GitHub Pages at `/linux-mdm/`), set `DOCS_BASE=/linux-mdm/` when building.

## Layout

| Folder | Section |
| --- | --- |
| `docs/guide/` | Getting started: introduction, architecture, quick start, concepts |
| `docs/install/` | Server install, configuration, fleet setup, upgrades, `mdmctl` |
| `docs/devices/` | Enrollment, the agent, inventory, remote commands, agent updates |
| `docs/configuration/` | Profiles, restrictions, repositories, custom settings, groups, extension attributes |
| `docs/automation/` | Scripts, policies, Self Service |
| `docs/people/` | Users and roles, Okta SCIM, lifecycles, assignments |
| `docs/security/` | Trust model, signing keys, post-quantum |
| `docs/operations/` | Multi-tenancy, the console, the demo, troubleshooting |
| `docs/reference/` | Restriction reference, YAML, API, files |

The sidebar and top navigation are in `docs/.vitepress/config.mts`. A new page must be added there to show up in the sidebar.

## The restriction reference is generated

[`reference/restrictions.md`](./restrictions.md) is generated from the restriction catalog in the Go code (`internal/plugins/*`), the same catalog the console's form builder uses. Don't edit it by hand. After changing a domain's settings, labels, limits or help text, run:

```sh
go run ./internal/docgen
```

`go test ./...` (and so CI) fails when the page is out of date, and when a domain is missing from it.

## Writing guidelines

- Write from the code, not from memory: check defaults, limits and messages in the source before you write them down.
- Start each page with what the feature is for, then how to use it in the console and with `mdmctl`/YAML, then how it works, then know-how and limits.
- Link to other pages with relative links to the `.md` file (`../devices/agent.md#files`); the build fails on dead links.
- Say plainly when something is not built yet or lives in an open pull request.
- The old top-level files (`docs/FLEET.md`, `docs/UPGRADE.md` and so on) are short pointers kept so existing links keep working. Edit the pages in the sections instead.
