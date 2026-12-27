# ActionGuard x402 · GitHub Actions CI/CD Supply-Chain & Billing Firewall
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-actionguard-x402-e2ca62b9/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-actionguard-x402-e2ca62b9)


Deterministic sub-5ms firewall for `.github/workflows/*.yml` that blocks `pull_request_target` PwnRequests, `${{ github.event.* }}` script injection RCE, unpinned third-party actions (`@v4` / `@main` instead of 40-char commit SHA), `secrets.*` exfiltration, `permissions: write-all`, and missing `timeout-minutes` billing traps before code merges.

## Endpoints & Channels

- **Live Portal & Scanner:** [actionguard.psyverse.fun](https://actionguard.psyverse.fun)
- **Streamable HTTP MCP:** `https://actionguard.psyverse.fun/mcp`
- **x402 Paid APIs (Base USDC):**
  - `POST /api/ci/audit-workflow` (`$0.002`)
  - `POST /api/ci/pin-plan` (`$0.003`)
  - `GET /api/ci/fixtures` (`$0.002`)
- **Zero-Network CLI & Local stdio MCP:**
  ```bash
  npx -y github:gewenbo01-debug/actionguard-x402 --audit --sample
  npx -y github:gewenbo01-debug/actionguard-x402 --scan-dir .github/workflows
  npx -y github:gewenbo01-debug/actionguard-x402 --stdio
  ```
- **Self-Hosted $19 Hardening Kit (6 MIT files):** Verify any `>= $19` USDC/USDT tx on Base/Arbitrum/Polygon/Ethereum/Optimism or unlock the full 83-kit stack at [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun).
- **Direct Settlement:** [psyverse.fun/payment](https://psyverse.fun/payment) (`gewenbo.eth`)
