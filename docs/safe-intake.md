# Safe Intake Boundary

This tool should run on local synthetic or sanitized MCP client config JSON.

Accept:

- redacted `mcpServers`, `servers`, `mcp.servers`, `context_servers`, or similar JSON blocks,
- synthetic examples,
- client name and non-sensitive config path,
- install error text with secrets removed.

Refuse:

- live API keys, OAuth tokens, bearer tokens, cookies, or password-manager exports,
- production database URLs,
- private customer data,
- screenshots that show secrets,
- account recovery material,
- security-setting change requests,
- vulnerability-disclosure handling,
- claims that the report certifies a config as safe.

Recommended redaction patterns:

```json
{
  "env": {
    "GITHUB_TOKEN": "${GITHUB_TOKEN}",
    "API_KEY": "<redacted>"
  }
}
```

If a user wants help with a real config later, ask for a minimal sanitized snippet first. Do not accept full private config folders, logs with tokens, or password-manager exports.
