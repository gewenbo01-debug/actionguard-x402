import {
  ACTIONGUARD_GUIDES,
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { generateCiFixtures, getSamplePinPlan, getSampleWorkflowAudit } from "./ciEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/ci/audit-workflow`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic GitHub Actions workflow firewall: blocks pull_request_target PwnRequests, script injection, unpinned SHAs, write-all permissions & secret exfiltration ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditWorkflowAtomic,
        "GitHub Actions CI/CD workflow security & billing audit ($0.002 Base USDC)",
        `${baseUrl}/api/ci/audit-workflow`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/ci/pin-plan`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Generate immutable 40-char SHA-pinning inventory, least-privilege permissions header & timeout-minutes patch plan for GitHub Actions ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.pinPlanAtomic,
        "GitHub Actions SHA-pinning & least-privilege patch plan ($0.003 Base USDC)",
        `${baseUrl}/api/ci/pin-plan`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/ci/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated GitHub Actions CI/CD supply-chain & billing regression fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated GitHub Actions CI security test fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/ci/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic GitHub Actions CI/CD Supply-Chain & Billing Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/workflow`,
    resources: [
      `${baseUrl}/api/ci/audit-workflow`,
      `${baseUrl}/api/ci/pin-plan`,
      `${baseUrl}/api/ci/fixtures`,
    ],
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "GitHub Actions CI/CD supply-chain firewall catching PwnRequests, script injection, unpinned SHAs, write-all permissions & missing timeout-minutes.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/ci/audit-workflow", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditWorkflowAtomic },
        { path: "/api/ci/pin-plan", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.pinPlanAtomic },
        { path: "/api/ci/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleWorkflow = getSampleWorkflowAudit("pwn_request_checkout");
  const samplePin = getSamplePinPlan("unpinned_tj_actions_supply_chain");
  const sampleFixtures = generateCiFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic GitHub Actions CI/CD supply-chain, PwnRequest, script injection, unpinned-SHA & billing timeout firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/workflow, /api/sample/pin-plan, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 ActionGuard CI Hardening Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/workflow": {
        get: {
          operationId: "getSampleWorkflowAudit",
          summary: "Calibrated offline GitHub Actions workflow audit sample",
          security: [],
          responses: {
            "200": { description: "Sample CI workflow audit JSON", content: { "application/json": { example: sampleWorkflow } } },
          },
        },
      },
      "/api/sample/pin-plan": {
        get: {
          operationId: "getSamplePinPlan",
          summary: "Calibrated offline SHA-pinning & permissions hardening plan sample",
          security: [],
          responses: {
            "200": { description: "Sample SHA-pinning plan JSON", content: { "application/json": { example: samplePin } } },
          },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleCiFixtures",
          summary: "Calibrated GitHub Actions supply-chain & billing chaos fixtures",
          security: [],
          responses: {
            "200": { description: "Fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
          },
        },
      },
      "/api/ci/audit-workflow": {
        post: {
          operationId: "auditCiWorkflow",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit a GitHub Actions YAML or public repo",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    yaml: { type: "string", description: "GitHub Actions workflow YAML content" },
                    repo: { type: "string", description: "Optional public owner/repo to scan" },
                    filename: { type: "string", default: ".github/workflows/ci.yml" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  yaml: "on:\n  pull_request_target:\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
                  filename: ".github/workflows/ci.yml",
                },
              },
            },
          },
          responses: {
            "200": { description: "CI workflow audit JSON", content: { "application/json": { example: sampleWorkflow } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/ci/pin-plan": {
        post: {
          operationId: "generateCiPinPlan",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to generate SHA-pinning & permissions patch plan",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    yaml: { type: "string", description: "GitHub Actions workflow YAML content" },
                    filename: { type: "string", default: ".github/workflows/ci.yml" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  yaml: "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: tj-actions/changed-files@v45\n",
                },
              },
            },
          },
          responses: {
            "200": { description: "SHA-pinning & least-privilege patch plan JSON", content: { "application/json": { example: samplePin } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/ci/fixtures": {
        get: {
          operationId: "getCiFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 GitHub Actions security chaos fixtures",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          parameters: [
            { name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } },
          ],
          responses: {
            "200": { description: "CI fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic GitHub Actions CI/CD supply-chain, PwnRequest, script-injection, unpinned-SHA & billing-timeout firewall via x402 ($0.002 Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Free Endpoints & Discovery
- Landing & Interactive Scanner: ${baseUrl}/
- MCP Endpoint (Streamable HTTP, 4 read-only tools): ${baseUrl}/mcp
- Free Sample Workflow Audit: ${baseUrl}/api/sample/workflow
- Free Sample SHA Pin Plan: ${baseUrl}/api/sample/pin-plan
- Free Sample Kit (2-file ZIP): ${baseUrl}/api/sample-kit
- OpenAPI 3.1 Spec: ${baseUrl}/openapi.json
- x402 Catalog: ${baseUrl}/.well-known/x402.json

## Paid x402 Endpoints (Base Mainnet USDC -> ${PAY_TO_ADDRESS})
- POST ${baseUrl}/api/ci/audit-workflow ($0.002 USDC)
- POST ${baseUrl}/api/ci/pin-plan ($0.003 USDC)
- GET ${baseUrl}/api/ci/fixtures ($0.002 USDC)

## Guides
${ACTIONGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`).join("\n")}

## Self-Hosted MIT Kit & Bundle
- $19 6-File CI Hardening Kit (5-chain USDC/USDT + PayPal): ${baseUrl}/#kit
- All-Tools Bundle ($59): ${HUB_URL}
`;
}
