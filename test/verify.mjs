import assert from "node:assert/strict";
import http from "node:http";
import { execFileSync } from "node:child_process";
import {
  auditWorkflowYaml,
  generateCiFixtures,
  generatePinAndHardeningPlan,
  getSampleWorkflowAudit,
} from "../src/ciEngine.js";
import { routeRequest } from "../src/router.js";
import { buildSampleZipBuffer, buildZipBuffer, signKitToken, verifyKitToken } from "../src/txVerifier.js";

// 1. Deterministic CI engine tests
const pwn = auditWorkflowYaml({
  yaml: `on:\n  pull_request_target:\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n      - run: npm test`,
});
assert.equal(pwn.verdict, "BLOCK");
assert.ok(pwn.riskScore >= 90);
assert.ok(pwn.findings.some((f) => f.id === "PWN_REQUEST_CHECKOUT"));

const inj = auditWorkflowYaml({
  yaml: `on: [issues]\npermissions:\n  contents: read\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo "\${{ github.event.issue.title }}"`,
});
assert.equal(inj.verdict, "BLOCK");
assert.ok(inj.findings.some((f) => f.id === "SCRIPT_INJECTION_UNTRUSTED_CTX"));

const safe = auditWorkflowYaml({
  yaml: `on: [pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false\n      - run: npm test`,
});
assert.equal(safe.verdict, "ALLOW");
assert.equal(safe.unpinnedCount, 0);

const pinPlan = generatePinAndHardeningPlan({
  yaml: `on: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: tj-actions/changed-files@v45\n      - uses: actions/checkout@v4\n`,
});
assert.equal(pinPlan.unpinnedCount, 2);
assert.equal(pinPlan.pinningTasks.length, 2);

const fixtures = generateCiFixtures({ scenario: "all" });
assert.equal(fixtures.count, 5);

// 2. ZIP & HMAC kit tests
const fullZip = buildZipBuffer();
const sampleZip = buildSampleZipBuffer();
assert.equal(fullZip.subarray(0, 2).toString(), "PK");
assert.equal(sampleZip.subarray(0, 2).toString(), "PK");
const tok = signKitToken({ txHash: "0x" + "a".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);

// 3. HTTP + x402 + MCP server tests
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const path of ["/", "/sitemap.xml", "/robots.txt", "/llms.txt", "/openapi.json", "/.well-known/x402.json", "/.well-known/mcp.json", "/api/health", "/api/sample/workflow", "/api/sample/pin-plan", "/api/sample/fixtures", "/api/sample-kit", "/badge.svg", "/report", "/guides/github-actions-pwn-request"]) {
    const getRes = await fetch(`${base}${path}`);
    assert.equal(getRes.status, 200, `GET ${path}`);
    const headRes = await fetch(`${base}${path}`, { method: "HEAD" });
    assert.equal(headRes.status, 200, `HEAD ${path}`);
  }

  for (const [method, path] of [
    ["POST", "/api/ci/audit-workflow"],
    ["POST", "/api/ci/pin-plan"],
    ["GET", "/api/ci/fixtures"],
  ]) {
    const r = await fetch(`${base}${path}`, { method });
    assert.equal(r.status, 402, `${method} ${path} should return 402`);
    assert.ok(r.headers.get("payment-required"), `${method} ${path} should set PAYMENT-REQUIRED`);
  }

  const mcpList = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpList.result.tools.length, 4);
  assert.ok(mcpList.result.tools.every((t) => t.annotations?.readOnlyHint === true));

  const mcpCall = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "audit_github_workflow", arguments: { sample: true } },
    }),
  }).then((r) => r.json());
  const parsedToolOut = JSON.parse(mcpCall.result.content[0].text);
  assert.equal(parsedToolOut.verdict, "BLOCK");

  const cliOut = JSON.parse(execFileSync("node", ["bin/cli.mjs", "--audit", "--sample"], { encoding: "utf8" }));
  assert.equal(cliOut.verdict, getSampleWorkflowAudit().verdict);

  console.log("ALL ActionGuard x402 tests passed!");
} finally {
  server.close();
}
