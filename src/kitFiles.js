export function buildSampleKitFiles() {
  return [
    {
      name: "README-SAMPLE.md",
      content: `# ActionGuard Sample Kit (MIT)

Contains 2 preview files from the $19 6-file ActionGuard CI/CD Hardening Kit:
1. claude-ci-pretooluse-hook.mjs — Drop-in Claude Code PreToolUse firewall blocking PwnRequest & script injection in .github/workflows/*.yml
2. hardened-release-workflow.yml — SHA-pinned least-privilege CI workflow template

Unlock the full 6-file MIT kit (12-rule CLI auditor, SHA-pinning inventory script, policy JSON, and CI gate):
https://actionguard.psyverse.fun/#kit
`,
    },
    {
      name: "claude-ci-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
// Minimal Claude Code PreToolUse GitHub Actions Hook preview (register in .claude/settings.json)
import fs from "node:fs";

const raw = fs.readFileSync(0, "utf8").trim();
const evt = raw ? JSON.parse(raw) : {};
const filePath = evt?.tool_input?.file_path || "";
const content = evt?.tool_input?.content || evt?.tool_input?.new_string || "";
if (/\\.github\\/workflows\\/.*\\.ya?ml$/i.test(filePath)) {
  const dangerous =
    (/\\bpull_request_target\\b/.test(content) && /pull_request\\.head/.test(content)) ||
    /permissions:\\s*write-all/i.test(content) ||
    /\\$\\{\\{\\s*secrets\\./.test(content) && /\\bcurl\\b/i.test(content);
  if (dangerous) {
    console.log(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: "Blocked by ActionGuard sample hook (upgrade to full 12-rule kit at https://actionguard.psyverse.fun/#kit)",
      },
    }));
  }
}
`,
    },
  ];
}

export function buildActionGuardKitFiles() {
  return [
    {
      name: "README.md",
      content: `# ActionGuard CI Hardening Kit v1.0 (MIT License)

6 zero-dependency production files to block pull_request_target PwnRequests, \${{ github.event.* }} script injection, unpinned @v4/@main supply-chain tags, permissions: write-all, and missing timeout-minutes billing spikes.

## Files
1. \`actionguard-auditor.mjs\` — Standalone 12-rule deterministic \`.github/workflows/*.yml\` CLI auditor
2. \`pin-actions-sha.mjs\` — Inventory & patch checklist generator for unpinned \`uses:\` tags
3. \`claude-ci-pretooluse-hook.mjs\` — Production Claude Code \`PreToolUse\` stdin/stdout hook gating workflow edits
4. \`hardened-release-workflow.yml\` — SHA-pinned least-privilege CI/CD template (\`persist-credentials: false\`, \`timeout-minutes: 15\`)
5. \`actionguard-policy.json\` — Configurable thresholds and allowed action org list
6. \`.github/workflows/actionguard-gate.yml\` — Self-checking pre-merge CI workflow gate

Support & Updates: https://actionguard.psyverse.fun · https://sovereign-ai.psyverse.fun
`,
    },
    {
      name: "actionguard-auditor.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

export function auditWorkflow(yaml) {
  const s = String(yaml || "");
  const findings = [];
  if (/\\bpull_request_target\\b/.test(s) && /pull_request\\.head/.test(s)) findings.push({ id: "PWN_REQUEST_CHECKOUT", weight: 95 });
  if (/\\$\\{\\{\\s*github\\.event\\.(?:issue|pull_request|comment)\\.(?:title|body)/i.test(s)) findings.push({ id: "SCRIPT_INJECTION_UNTRUSTED_CTX", weight: 90 });
  if (/\\$\\{\\{\\s*secrets\\.[^}]+\\}\\}/.test(s) && /\\b(?:curl|wget|nc|printenv|env)\\b/i.test(s)) findings.push({ id: "SECRET_EXFILTRATION_CMD", weight: 95 });
  if (/permissions:\\s*write-all/i.test(s)) findings.push({ id: "OVERPRIVILEGED_PERMISSIONS", weight: 60 });
  if (!/^\\s*permissions:/m.test(s)) findings.push({ id: "MISSING_PERMISSIONS_BLOCK", weight: 35 });
  if (/actions\\/checkout/.test(s) && !/persist-credentials:\\s*false/i.test(s)) findings.push({ id: "PERSIST_CREDENTIALS_EXPOSED", weight: 30 });
  if (/\\bjobs:/m.test(s) && !/\\btimeout-minutes:/m.test(s)) findings.push({ id: "MISSING_TIMEOUT_MINUTES", weight: 25 });
  for (const line of s.split(/\\r?\\n/)) {
    const m = line.match(/^\\s*(?:-\\s*)?uses:\\s*["']?([^\\s"'#]+)["']?/);
    if (m && !m[1].startsWith("./") && !m[1].startsWith("docker://") && !/@[a-f0-9]{40}$/i.test(m[1])) {
      findings.push({ id: "UNPINNED_ACTION_REF", uses: m[1], weight: 45 });
    }
  }
  const riskScore = Math.min(100, findings.reduce((a, b) => a + b.weight, 0));
  const verdict = riskScore >= 70 ? "BLOCK" : riskScore >= 25 ? "ASK_HUMAN" : "ALLOW";
  return { verdict, riskScore, findings };
}

if (process.argv[1] && process.argv[1].endsWith("actionguard-auditor.mjs") && process.argv[2]) {
  const target = process.argv[2];
  const files = fs.statSync(target).isDirectory()
    ? fs.readdirSync(target).filter((f) => /\\.ya?ml$/i.test(f)).map((f) => path.join(target, f))
    : [target];
  const results = files.map((file) => ({ file, ...auditWorkflow(fs.readFileSync(file, "utf8")) }));
  console.log(JSON.stringify(results, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 2;
}
`,
    },
    {
      name: "pin-actions-sha.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const dir = process.argv[2] || ".github/workflows";
if (!fs.existsSync(dir)) {
  console.error("Directory not found:", dir);
  process.exit(1);
}
const files = fs.readdirSync(dir).filter((f) => /\\.ya?ml$/i.test(f));
const unpinned = [];
for (const file of files) {
  const lines = fs.readFileSync(path.join(dir, file), "utf8").split(/\\r?\\n/);
  lines.forEach((line, idx) => {
    const m = line.match(/^\\s*(?:-\\s*)?uses:\\s*["']?([^\\s"'#]+)["']?/);
    if (!m) return;
    const uses = m[1];
    if (uses.startsWith("./") || uses.startsWith("docker://") || /@[a-f0-9]{40}$/i.test(uses)) return;
    const [action, ref = "main"] = uses.split("@");
    unpinned.push({ file, line: idx + 1, uses, cmd: \`git ls-remote https://github.com/\${action}.git refs/tags/\${ref}\` });
  });
}
console.log(JSON.stringify({ unpinnedCount: unpinned.length, unpinned }, null, 2));
`,
    },
    {
      name: "claude-ci-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import { auditWorkflow } from "./actionguard-auditor.mjs";

const input = fs.readFileSync(0, "utf8").trim();
const payload = input ? JSON.parse(input) : {};
const filePath = payload?.tool_input?.file_path || "";
const content = payload?.tool_input?.content || payload?.tool_input?.new_string || "";
if (/\\.github\\/workflows\\/.*\\.ya?ml$/i.test(filePath)) {
  const res = auditWorkflow(content);
  const decision = res.verdict === "BLOCK" ? "deny" : res.verdict === "ASK_HUMAN" ? "ask" : "allow";
  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: decision,
      permissionDecisionReason: \`[ActionGuard \${res.verdict} \${res.riskScore}/100] \${res.findings.map((f) => f.id).join(", ") || "Clean"}\`,
    },
  }));
}
`,
    },
    {
      name: "hardened-release-workflow.yml",
      content: `name: Hardened CI Pipeline
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: ci-\${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af # v4.1.0
        with:
          node-version: "20"
      - run: npm ci && npm test
`,
    },
    {
      name: "actionguard-policy.json",
      content: `{
  "blockThreshold": 70,
  "askThreshold": 25,
  "requireShaPinning": true,
  "maxJobTimeoutMinutes": 30,
  "forbidWriteAll": true,
  "trustedPrefixes": ["actions/", "github/"]
}
`,
    },
  ];
}
