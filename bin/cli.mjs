#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  auditWorkflowYaml,
  generateCiFixtures,
  generatePinAndHardeningPlan,
  getSamplePinPlan,
  getSampleWorkflowAudit,
} from "../src/ciEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleWorkflowAudit(getArg("--scenario", "pwn_request_checkout")), null, 2));
  } else {
    const yaml = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditWorkflowYaml({ yaml, filename: fs.existsSync(target) ? target : ".github/workflows/ci.yml" });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".github/workflows");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const files = fs.readdirSync(dir).filter((f) => /\.(ya?ml)$/i.test(f));
  const results = files.map((f) =>
    auditWorkflowYaml({ yaml: fs.readFileSync(path.join(dir, f), "utf8"), filename: path.join(dir, f) })
  );
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--pin-plan")) {
  const target = getArg("--pin-plan");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSamplePinPlan(getArg("--scenario", "unpinned_tj_actions_supply_chain")), null, 2));
  } else {
    const yaml = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(generatePinAndHardeningPlan({ yaml, filename: target }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateCiFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`ActionGuard x402 CLI (https://actionguard.psyverse.fun)
Usage:
  actionguard-x402 --stdio
  actionguard-x402 --audit <workflow.yml>
  actionguard-x402 --audit --sample [--scenario pwn_request_checkout]
  actionguard-x402 --scan-dir .github/workflows
  actionguard-x402 --pin-plan <workflow.yml>
  actionguard-x402 --fixtures [all|pwn_request_checkout|...]`);
}
