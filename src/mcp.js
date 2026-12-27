import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditWorkflowYaml,
  generateCiFixtures,
  generatePinAndHardeningPlan,
  getSamplePinPlan,
  getSampleWorkflowAudit,
  validateWorkflowInput,
} from "./ciEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_github_workflow",
    description:
      "Deterministic pre-merge GitHub Actions firewall: detects pull_request_target PwnRequests, untrusted github.event.* script injection, unpinned @v4/@main actions, write-all permissions, secret exfiltration, and missing timeout-minutes.",
    annotations: {
      title: "GitHub Actions CI/CD Security Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        yaml: { type: "string", maxLength: 131072, description: "Raw GitHub Actions workflow YAML content" },
        filename: { type: "string", description: "Optional workflow path label (default .github/workflows/ci.yml)" },
        sample: { type: "boolean", description: "Return calibrated pull_request_target PwnRequest sample audit" },
      },
    },
  },
  {
    name: "generate_sha_pin_plan",
    description:
      "Extract all mutable third-party and first-party uses: action tags in a GitHub Actions workflow and emit a 40-char commit SHA pinning checklist + least-privilege permissions & timeout-minutes patch.",
    annotations: {
      title: "GitHub Actions SHA Pinning & Hardening Planner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        yaml: { type: "string", maxLength: 131072, description: "Raw GitHub Actions workflow YAML content" },
        filename: { type: "string", description: "Optional workflow path label" },
        sample: { type: "boolean", description: "Return calibrated unpinned action supply-chain sample plan" },
      },
    },
  },
  {
    name: "generate_ci_fixtures",
    description:
      "Generate deterministic regression fixtures for GitHub Actions CI firewalls (PwnRequest checkout, script injection, unpinned tj-actions supply chain, missing timeout-minutes, hardened SHA-pinned CI).",
    annotations: {
      title: "CI/CD Supply-Chain Chaos Fixtures",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        scenario: {
          type: "string",
          enum: [
            "all",
            "pwn_request_checkout",
            "script_injection_issue_title",
            "unpinned_tj_actions_supply_chain",
            "missing_timeout_write_all",
            "hardened_sha_pinned_ci",
          ],
          description: "Fixture scenario to generate (default all)",
        },
      },
    },
  },
  {
    name: "get_actionguard_health",
    description: "Check ActionGuard x402 service health, Base USDC treasury address, and deterministic CI rule engine status.",
    annotations: {
      title: "ActionGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_actionguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_github_workflow") {
      const yaml = args.yaml ?? args.content;
      if (!args.sample && !yaml) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'yaml' string or set sample: true" }],
        });
      }
      if (yaml) {
        const err = validateWorkflowInput({ yaml });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/ci/audit-workflow",
        amountAtomic: PRICING.auditWorkflowAtomic,
        description: "GitHub Actions CI/CD workflow security & billing audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !yaml
            ? getSampleWorkflowAudit("pwn_request_checkout")
            : auditWorkflowYaml({ yaml, filename: args.filename || ".github/workflows/ci.yml" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "generate_sha_pin_plan") {
      const yaml = args.yaml ?? args.content;
      if (yaml) {
        const err = validateWorkflowInput({ yaml });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/ci/pin-plan",
        amountAtomic: PRICING.pinPlanAtomic,
        description: "GitHub Actions SHA-pinning & least-privilege patch plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !yaml
            ? getSamplePinPlan("unpinned_tj_actions_supply_chain")
            : generatePinAndHardeningPlan({ yaml, filename: args.filename || ".github/workflows/ci.yml" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "generate_ci_fixtures") {
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/ci/fixtures",
        amountAtomic: PRICING.fixturesAtomic,
        description: "Calibrated GitHub Actions CI security test fixtures ($0.002 Base USDC)",
        runner: async () => generateCiFixtures({ scenario: args.scenario || "all" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Unsupported method: ${method}`);
}
