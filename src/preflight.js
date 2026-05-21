#!/usr/bin/env node

const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
const DEFAULT_FIXTURE_DIR = path.join(ROOT, "examples");
const DEFAULT_OUT = path.join(ROOT, "reports", "sample-report.md");

function argValue(flag, fallback) {
  const index = process.argv.indexOf(flag);
  if (index === -1 || index + 1 >= process.argv.length) return fallback;
  return process.argv[index + 1];
}

function printHelp() {
  console.log(`mcp-client-config-preflight

Local preflight report for sanitized MCP client config JSON files.

Usage:
  node src/preflight.js --config-dir examples --out reports/sample-report.md

Options:
  --config-dir <dir>  Directory containing sanitized .json config examples.
  --out <file>        Markdown report path.
  --help              Show this help.

This tool reads local files only, makes no network calls, and is not a
security certification or vulnerability scanner.`);
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeText(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, "utf8");
}

function mdEscape(value) {
  return String(value).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function row(cells) {
  return `| ${cells.join(" | ")} |`;
}

function severityRank(severity) {
  return { high: 3, review: 2, watch: 1 }[severity] || 0;
}

function finding(severity, client, server, issue, evidence, recommendation) {
  return { severity, client, server, issue, evidence, recommendation };
}

function isPlaceholder(value) {
  return (
    value === "" ||
    /^\$[A-Z0-9_]+$/.test(value) ||
    /^\$\{[A-Z0-9_]+\}$/.test(value) ||
    /^<[^>]+>$/.test(value) ||
    /^{{[^}]+}}$/.test(value) ||
    /redacted|placeholder|example|dummy|synthetic|do[_-]?not[_-]?use/i.test(value)
  );
}

function secretShaped(value) {
  return /(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|Bearer\s+[A-Za-z0-9_.-]{8,}|postgres:\/\/[^/\s:]+:[^@\s]+@)/i.test(
    value
  );
}

function collectSensitiveValues(value, trail = []) {
  const hits = [];
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      hits.push(...collectSensitiveValues(item, trail.concat(`[${index}]`)));
    });
    return hits;
  }
  if (!value || typeof value !== "object") {
    if (typeof value === "string" && secretShaped(value) && !isPlaceholder(value)) {
      hits.push({ path: trail.join("."), value });
    }
    return hits;
  }
  for (const [key, item] of Object.entries(value)) {
    const nextTrail = trail.concat(key);
    if (
      typeof item === "string" &&
      /(token|key|secret|password|credential|authorization|cookie|database_url|db_url)/i.test(
        key
      ) &&
      item.length >= 8 &&
      !isPlaceholder(item)
    ) {
      hits.push({ path: nextTrail.join("."), value: item });
    }
    hits.push(...collectSensitiveValues(item, nextTrail));
  }
  return hits;
}

function commandParts(server) {
  const command = String(server.command || server.type || "");
  const args = Array.isArray(server.args) ? server.args.map(String) : [];
  return { command, args, commandLine: [command].concat(args).filter(Boolean).join(" ") };
}

function packageArg(command, args) {
  if (!/(npx|uvx|pipx|bunx|pnpm|yarn|npm)$/i.test(command)) return null;
  const ignored = new Set([
    "-y",
    "--yes",
    "--package",
    "--from",
    "--with",
    "run",
    "dlx",
    "exec",
  ]);
  return (args || []).find((arg) => {
    if (!arg || ignored.has(arg) || arg.startsWith("-")) return false;
    if (/^[./~]|^[A-Z]:\\/i.test(arg) || /:\/\//.test(arg)) return false;
    return /[a-z0-9@_-]/i.test(arg);
  });
}

function packagePinned(pkg) {
  if (!pkg) return false;
  if (pkg.startsWith("@")) return /@[^/]+\/[^@]+@[^@]+$/.test(pkg);
  return /^[^@]+@[^@]+$/.test(pkg) || /==/.test(pkg);
}

function extractServers(config) {
  const sources = [];
  if (config.mcpServers) sources.push(["mcpServers", config.mcpServers]);
  if (config.servers) sources.push(["servers", config.servers]);
  if (config.mcp && config.mcp.servers) sources.push(["mcp.servers", config.mcp.servers]);
  if (config.context_servers) sources.push(["context_servers", config.context_servers]);
  if (config.experimental && config.experimental.mcpServers) {
    sources.push(["experimental.mcpServers", config.experimental.mcpServers]);
  }

  const entries = [];
  for (const [shape, servers] of sources) {
    if (!servers || typeof servers !== "object") continue;
    for (const [name, server] of Object.entries(servers)) {
      entries.push({ shape, name, server: server || {} });
    }
  }
  return entries;
}

function analyzeServer(client, entry) {
  const findings = [];
  const serverName = `${entry.shape}.${entry.name}`;
  const { command, args, commandLine } = commandParts(entry.server);
  const text = JSON.stringify(entry.server);
  const sensitiveHits = collectSensitiveValues(entry.server);

  for (const hit of sensitiveHits) {
    findings.push(
      finding(
        "high",
        client,
        serverName,
        "Inline secret or credential-shaped value",
        `${hit.path} contains a non-placeholder value shape.`,
        "Replace with an environment variable reference before sharing, auditing, or installing the config."
      )
    );
  }

  const pkg = packageArg(command, args);
  if (pkg && !packagePinned(pkg)) {
    findings.push(
      finding(
        "review",
        client,
        serverName,
        "Unpinned package launcher",
        commandLine,
        "Pin the package version or install from a reviewed local path before wiring it into a persistent agent client."
      )
    );
  }

  if (/--(allow-all|allow-write|write|delete|exec|shell|dangerously|skip-permissions|root|filesystem|full-access)/i.test(text)) {
    findings.push(
      finding(
        "review",
        client,
        serverName,
        "Broad local permission argument",
        commandLine || text.slice(0, 160),
        "Prefer read-only mode, narrow project paths, and explicit tool allowlists."
      )
    );
  }

  if (/(^|\s)(\/|C:\\Users\\[^\\\s]+|\/Users\/[^/\s]+|\/home\/[^/\s]+)(\s|$)/i.test(commandLine)) {
    findings.push(
      finding(
        "review",
        client,
        serverName,
        "Broad filesystem path exposure",
        commandLine,
        "Limit file access to the smallest project folder needed for the workflow."
      )
    );
  }

  if (entry.server.url && /^http:\/\//i.test(String(entry.server.url))) {
    findings.push(
      finding(
        "high",
        client,
        serverName,
        "Plain HTTP remote MCP endpoint",
        String(entry.server.url),
        "Use HTTPS or keep the server local; never send credentials over plain HTTP."
      )
    );
  }

  if (entry.server.headers && !entry.server.headersHelper) {
    findings.push(
      finding(
        "review",
        client,
        serverName,
        "Static headers without helper or env indirection",
        Object.keys(entry.server.headers).join(", "),
        "Move auth headers behind environment variables or a client-supported secure helper."
      )
    );
  }

  if (Array.isArray(entry.server.alwaysAllow) && entry.server.alwaysAllow.length > 0) {
    findings.push(
      finding(
        "review",
        client,
        serverName,
        "Always-allow tools configured",
        entry.server.alwaysAllow.join(", "),
        "Review whether these tools should require user confirmation, especially shell, write, delete, or external network actions."
      )
    );
  }

  if (!command && !entry.server.url) {
    findings.push(
      finding(
        "watch",
        client,
        serverName,
        "No command or URL found",
        "Server entry may be a client-specific shape this proof does not fully understand.",
        "Confirm the client format before treating the report as complete."
      )
    );
  }

  return findings;
}

function analyzeFile(file) {
  const base = path.basename(file);
  let config;
  try {
    config = readJson(file);
  } catch (error) {
    return {
      file,
      client: base,
      servers: [],
      findings: [
        finding("high", base, "(file)", "Invalid JSON", error.message, "Fix parsing before review."),
      ],
    };
  }

  const client = config.client || base;
  const servers = extractServers(config);
  const findings = servers.flatMap((entry) => analyzeServer(client, entry));
  if (servers.length === 0) {
    findings.push(
      finding(
        "watch",
        client,
        "(file)",
        "No MCP server block found",
        "Supported shapes: mcpServers, servers, mcp.servers, context_servers, experimental.mcpServers.",
        "Add client-specific parser support if this shape matters."
      )
    );
  }
  return { file, client, servers, findings };
}

function counts(results) {
  const out = { high: 0, review: 0, watch: 0 };
  for (const result of results) {
    for (const item of result.findings) out[item.severity] += 1;
  }
  return out;
}

function render(results) {
  const count = counts(results);
  const allFindings = results
    .flatMap((result) => result.findings.map((item) => ({ ...item, file: path.basename(result.file) })))
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity));

  const lines = [];
  lines.push("# MCP Client-Config Preflight Sample Report");
  lines.push("");
  lines.push(`Generated: ${new Date().toISOString()}`);
  lines.push("");
  lines.push("## Executive Read");
  lines.push("");
  lines.push(
    `This local run scanned ${results.length} synthetic or sanitized MCP client config files across ${results.reduce(
      (sum, result) => sum + result.servers.length,
      0
    )} declared server entries. It found ${count.high} high, ${count.review} review, and ${count.watch} watch findings.`
  );
  lines.push("");
  lines.push(
    "This report is a preflight checklist, not a security certification, vulnerability disclosure, vulnerability scan, or safety guarantee. Review the findings before installing or sharing any config."
  );
  lines.push("");
  lines.push("## Safe Intake Boundary");
  lines.push("");
  lines.push("- Accept only redacted MCP client config text or synthetic examples.");
  lines.push("- Do not accept live API keys, private tokens, password-manager exports, screenshots with secrets, production database URLs, or account recovery material.");
  lines.push("- Ask the user to replace secrets with `${ENV_VAR}` or `<redacted>` before review.");
  lines.push("- Treat local paths as sensitive when they reveal client names, internal repos, personal folders, or production systems.");
  lines.push("");
  lines.push("## Config Coverage");
  lines.push("");
  lines.push(row(["File", "Client", "Server entries", "Findings"]));
  lines.push(row(["---", "---", "---:", "---:"]));
  for (const result of results) {
    lines.push(
      row([
        mdEscape(path.basename(result.file)),
        mdEscape(result.client),
        String(result.servers.length),
        String(result.findings.length),
      ])
    );
  }
  lines.push("");
  lines.push("## Findings");
  lines.push("");
  lines.push(row(["Severity", "Client", "Server", "Issue", "Evidence", "Suggested fix"]));
  lines.push(row(["---", "---", "---", "---", "---", "---"]));
  for (const item of allFindings) {
    lines.push(
      row([
        item.severity,
        mdEscape(item.client),
        mdEscape(item.server),
        mdEscape(item.issue),
        mdEscape(item.evidence),
        mdEscape(item.recommendation),
      ])
    );
  }
  if (allFindings.length === 0) {
    lines.push("No findings from this proof packet.");
  }
  lines.push("");
  lines.push("## Buyer-Readable Interpretation");
  lines.push("");
  lines.push("- **High** means the config should not be shared or installed until fixed.");
  lines.push("- **Review** means the config may work, but it should be narrowed, pinned, or manually checked before routine agent use.");
  lines.push("- **Watch** means the scanner needs client-specific context or a human should verify the shape.");
  lines.push("");
  lines.push("## Release-Candidate Notes");
  lines.push("");
  lines.push("This local release candidate is suitable for a later public proof only if all are true:");
  lines.push("");
  lines.push("- The report can be understood by a non-security MCP user in under two minutes.");
  lines.push("- The tool accepts pasted sanitized configs without storing sensitive data.");
  lines.push("- The README clearly says this is a preflight report, not a security guarantee.");
  lines.push("- A measurable distribution surface exists: GitHub repo traffic, issue templates, docs page analytics, or inbound config-review requests.");
  lines.push("- No registry, marketplace, paid rail, payout, KYC, tax, bank, account-security, cold outreach, or public vulnerability claim is needed for the first test.");
  lines.push("");
  lines.push("## Current Beta Status");
  lines.push("");
  lines.push(
    "Use this on synthetic or sanitized examples only. If this release candidate is published later, measure repo traffic, stars, issues, requested config reviews, install questions, and sponsor/pricing/audit intent before adding features or paid rails."
  );
  lines.push("");
  return `${lines.join("\n")}\n`;
}

function listJsonFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((name) => name.endsWith(".json"))
    .sort()
    .map((name) => path.join(dir, name));
}

function main() {
  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    printHelp();
    return;
  }
  const fixtureDir = path.resolve(argValue("--config-dir", DEFAULT_FIXTURE_DIR));
  const outPath = path.resolve(argValue("--out", DEFAULT_OUT));
  const results = listJsonFiles(fixtureDir).map(analyzeFile);
  writeText(outPath, render(results));
  console.log(
    JSON.stringify(
      {
        fixtureDir,
        outPath,
        files: results.length,
        servers: results.reduce((sum, result) => sum + result.servers.length, 0),
        findings: counts(results),
      },
      null,
      2
    )
  );
}

if (require.main === module) {
  main();
}
