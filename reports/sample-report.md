# MCP Client-Config Preflight Sample Report

Generated: 2026-05-21T21:08:09.479Z

## Executive Read

This local run scanned 6 synthetic or sanitized MCP client config files across 12 declared server entries. It found 2 high, 11 review, and 0 watch findings.

This report is a preflight checklist, not a security certification, vulnerability disclosure, vulnerability scan, or safety guarantee. Review the findings before installing or sharing any config.

## Safe Intake Boundary

- Accept only redacted MCP client config text or synthetic examples.
- Do not accept live API keys, private tokens, password-manager exports, screenshots with secrets, production database URLs, or account recovery material.
- Ask the user to replace secrets with `${ENV_VAR}` or `<redacted>` before review.
- Treat local paths as sensitive when they reveal client names, internal repos, personal folders, or production systems.

## Config Coverage

| File | Client | Server entries | Findings |
| --- | --- | ---: | ---: |
| claude-code-project.mcp.json | Claude Code project config | 2 | 2 |
| claude-desktop-config.json | Claude Desktop | 2 | 2 |
| cline-roo-settings.json | Cline / Roo-like settings | 2 | 4 |
| codex-cli-mcp.json | Codex CLI / generic agent | 2 | 2 |
| cursor-project-mcp.json | Cursor | 2 | 2 |
| vscode-mcp.json | VS Code | 2 | 1 |

## Findings

| Severity | Client | Server | Issue | Evidence | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| high | Claude Code project config | mcpServers.customer-db | Inline secret or credential-shaped value | args.[3] contains a non-placeholder value shape. | Replace with an environment variable reference before sharing, auditing, or installing the config. |
| high | Codex CLI / generic agent | experimental.mcpServers.remote-http-dev | Plain HTTP remote MCP endpoint | http://localhost:8080/mcp | Use HTTPS or keep the server local; never send credentials over plain HTTP. |
| review | Claude Code project config | mcpServers.customer-db | Unpinned package launcher | npx -y customer-db-mcp --db-url postgres://demo_user:demo_pass@localhost:5432/customer_app | Pin the package version or install from a reviewed local path before wiring it into a persistent agent client. |
| review | Claude Desktop | mcpServers.github-admin-inline-token | Unpinned package launcher | npx -y @modelcontextprotocol/server-github --write --delete | Pin the package version or install from a reviewed local path before wiring it into a persistent agent client. |
| review | Claude Desktop | mcpServers.github-admin-inline-token | Broad local permission argument | npx -y @modelcontextprotocol/server-github --write --delete | Prefer read-only mode, narrow project paths, and explicit tool allowlists. |
| review | Cline / Roo-like settings | mcpServers.shell-admin | Unpinned package launcher | uvx shell-mcp --root / --allow-write --dangerously-skip-permissions | Pin the package version or install from a reviewed local path before wiring it into a persistent agent client. |
| review | Cline / Roo-like settings | mcpServers.shell-admin | Broad local permission argument | uvx shell-mcp --root / --allow-write --dangerously-skip-permissions | Prefer read-only mode, narrow project paths, and explicit tool allowlists. |
| review | Cline / Roo-like settings | mcpServers.shell-admin | Broad filesystem path exposure | uvx shell-mcp --root / --allow-write --dangerously-skip-permissions | Limit file access to the smallest project folder needed for the workflow. |
| review | Cline / Roo-like settings | mcpServers.shell-admin | Always-allow tools configured | run_shell_command, write_file, delete_file | Review whether these tools should require user confirmation, especially shell, write, delete, or external network actions. |
| review | Codex CLI / generic agent | experimental.mcpServers.remote-http-dev | Static headers without helper or env indirection | Authorization | Move auth headers behind environment variables or a client-supported secure helper. |
| review | Cursor | mcp.servers.workspace-writer | Broad local permission argument | node C:\Users\demo\Downloads\workspace-mcp\index.js --root C:\Users\demo --allow-write | Prefer read-only mode, narrow project paths, and explicit tool allowlists. |
| review | Cursor | mcp.servers.workspace-writer | Broad filesystem path exposure | node C:\Users\demo\Downloads\workspace-mcp\index.js --root C:\Users\demo --allow-write | Limit file access to the smallest project folder needed for the workflow. |
| review | VS Code | servers.internal-api | Static headers without helper or env indirection | Authorization | Move auth headers behind environment variables or a client-supported secure helper. |

## Buyer-Readable Interpretation

- **High** means the config should not be shared or installed until fixed.
- **Review** means the config may work, but it should be narrowed, pinned, or manually checked before routine agent use.
- **Watch** means the scanner needs client-specific context or a human should verify the shape.

## Release-Candidate Notes

This local release candidate is suitable for a later public proof only if all are true:

- The report can be understood by a non-security MCP user in under two minutes.
- The tool accepts pasted sanitized configs without storing sensitive data.
- The README clearly says this is a preflight report, not a security guarantee.
- A measurable distribution surface exists: GitHub repo traffic, issue templates, docs page analytics, or inbound config-review requests.
- No registry, marketplace, paid rail, payout, KYC, tax, bank, account-security, cold outreach, or public vulnerability claim is needed for the first test.

## Current Beta Status

Use this on synthetic or sanitized examples only. If this release candidate is published later, measure repo traffic, stars, issues, requested config reviews, install questions, and sponsor/pricing/audit intent before adding features or paid rails.

