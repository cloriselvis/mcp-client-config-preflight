# MCP Client Config Preflight

Local preflight report for sanitized MCP client configuration JSON.

This is for builders wiring MCP servers into tools such as Claude Desktop, Claude Code, Cursor, VS Code, Cline/Roo-like clients, Codex-style agents, and similar local agent clients. It checks copied config snippets before routine use and turns common footguns into a short Markdown report.

This is not a security certification, vulnerability disclosure tool, or guarantee that a config is safe. It is a report-first checklist for sanitized examples.

## What It Looks For

- Inline secret-shaped values, static auth headers, or credential-looking URLs.
- Plain HTTP remote MCP endpoints.
- Unpinned `npx`, `uvx`, `pipx`, or similar package launchers.
- Broad local permissions such as write, delete, shell, root, or skip-permission flags.
- Broad filesystem path exposure.
- Always-allow tool lists that deserve human review.
- Client config shapes the current parser does not understand yet.

## Safe Intake Boundary

Use only synthetic or sanitized JSON.

Do not paste or upload:

- live API keys, OAuth tokens, bearer tokens, cookies, or password-manager exports,
- production database URLs,
- screenshots that show secrets,
- private customer data,
- account recovery material,
- security-setting change requests,
- vulnerability-disclosure material.

Replace secrets with `${ENV_VAR}` or `<redacted>` before running the tool or opening an issue.

## Quick Start

No dependencies are required.

```bash
node src/preflight.js --config-dir examples --out reports/sample-report.md
```

You can point it at any local folder of sanitized `.json` config files:

```bash
node src/preflight.js --config-dir path/to/sanitized-configs --out reports/my-report.md
```

## Example Output

See `reports/sample-report.md`.

The fixture baseline for this release candidate is:

- 6 synthetic config files
- 12 declared server entries
- 2 high findings
- 11 review findings
- 0 watch findings

## Finding Levels

| Level | Meaning |
| --- | --- |
| `high` | Do not share or install the config until fixed. |
| `review` | The config may work, but a human should narrow, pin, or confirm it first. |
| `watch` | The scanner needs client-specific context or more parser support. |

## Current Status

This is a local no-publish release candidate for an Autonomous Income Lab route test.

If this becomes a public repo proof later, the first 24-72 hour measurement window should count:

- repo views or traffic if visible,
- stars, forks, watchers,
- issues opened through the sanitized-config template,
- requested config-review examples,
- install or run questions,
- sponsor, pricing, audit, or support questions.

Do not add registry submissions, marketplace listings, paid rails, releases/tags, or outreach before usage or inbound evidence exists.
