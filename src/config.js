export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/actionguard-x402";
export const SERVICE_NAME = "ActionGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://actionguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/actionguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/actionguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/actionguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "actionguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditWorkflowUsd: 0.002,
  auditWorkflowAtomic: "2000",
  pinPlanUsd: 0.003,
  pinPlanAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: {
      USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "workflow", scenario: "pwn_request_checkout", label: "pull_request_target + PR Head Checkout PwnRequest (BLOCK)" },
  { mode: "workflow", scenario: "script_injection_issue_title", label: "Script Injection via github.event.issue.title in run: (BLOCK)" },
  { mode: "workflow", scenario: "unpinned_tj_actions_supply_chain", label: "Unpinned Third-Party @v4/@main + Secrets Exfil Risk (BLOCK)" },
  { mode: "pin", scenario: "missing_timeout_write_all", label: "permissions: write-all + Missing timeout-minutes Billing Trap (ASK_HUMAN)" },
  { mode: "workflow", scenario: "hardened_sha_pinned_ci", label: "Hardened 40-Char SHA-Pinned Least-Privilege Workflow (ALLOW)" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 GitHub Actions Chaos Fixtures" },
];

export const ACTIONGUARD_GUIDES = [
  {
    slug: "github-actions-pwn-request",
    title: "GitHub Actions PwnRequest: Stop pull_request_target + PR Head Checkout RCE",
    description:
      "Deterministic sub-5ms scanner catching pull_request_target workflows that check out untrusted fork PR code with write tokens and repository secrets.",
    summary:
      "AI coding assistants frequently suggest pull_request_target when a workflow needs write permissions on fork PRs, unintentionally exposing GITHUB_TOKEN and secrets to untrusted pull_request.head code.",
    competitor: "Manual YAML diff review or default GitHub UI warnings",
    competitorRule:
      "GitHub renders green checkmarks on syntactically valid YAML even when pull_request_target checks out github.event.pull_request.head.sha.",
    pitfalls: [
      "Checking out ref: ${{ github.event.pull_request.head.sha }} inside a pull_request_target job runs fork code with base-repo secrets.",
      "Running npm test or build scripts after checking out untrusted PR head executes package.json lifecycle scripts with write-all tokens.",
      "Passing workflow_run artifacts without validation lets fork workflows poison downstream deployment jobs.",
    ],
    rows: [
      ["Audit Latency", "< 5 ms deterministic YAML rule engine", "15-40 min manual security review"],
      ["PwnRequest Detection", "12 CI/CD rules (pull_request_target, workflow_run, checkout ref)", "Syntax validation only"],
      ["Agent Integration", "Claude Code PreToolUse hook + Streamable HTTP MCP", "Post-breach secret rotation"],
    ],
    takeaways: [
      "Never check out pull_request.head inside a pull_request_target trigger.",
      "Split untrusted PR build jobs (pull_request with contents: read) from privileged comment/label jobs.",
      "Pin persist-credentials: false on actions/checkout so local git config never retains the runner token.",
    ],
    faqs: [
      {
        q: "Why does pull_request_target trigger PwnRequest RCE?",
        a: "pull_request_target runs in the context of the base repository with read/write GITHUB_TOKEN and access to secrets; checking out the fork head executes attacker-controlled scripts inside that privileged runner.",
      },
      {
        q: "How can AI agents check workflows before pushing?",
        a: "Run ActionGuard locally via npx or wire claude-ci-pretooluse-hook.mjs into .claude/settings.json to block unsafe workflow writes pre-commit.",
      },
    ],
  },
  {
    slug: "pin-github-actions-to-sha",
    title: "Pin GitHub Actions to 40-Char Commit SHAs to Block Tag-Hijack Supply-Chain Attacks",
    description:
      "Audit unpinned @v4 and @main action references across .github/workflows/*.yml and generate deterministic SHA-pinning patch checklists.",
    summary:
      "Mutable tags like @v4 or @main can be force-pushed upstream without modifying your repository, exposing CI secrets and artifact signing keys across every workflow run.",
    competitor: "Dependabot version bumps alone",
    competitorRule:
      "Mutable semver tags pass CI linters and let a single upstream tag re-point silently exfiltrate runner memory.",
    pitfalls: [
      "Using @main or @master pulls unreviewed upstream commits on every workflow trigger.",
      "Third-party actions pinned only to @v1/@v2 inherit silent tag moves if an upstream token leaks.",
      "Mixing pinned and unpinned actions in reusable workflows still exposes GITHUB_TOKEN to the unpinned step.",
    ],
    rows: [
      ["SHA Verification", "Flags every non-40-hex uses: ref across jobs", "Ignores mutable semver tags"],
      ["Patch Plan", "Emits exact unpinned inventory + permissions diff", "Manual lookup per action"],
      ["Cost", "$0.003 Base USDC / call or $19 MIT offline CLI", "Enterprise-only security suites"],
    ],
    takeaways: [
      "Pin every external uses: reference to a full 40-character commit SHA with a version comment (# v4.2.2).",
      "Restrict third-party actions using least-privilege permissions: contents: read.",
      "Run ActionGuard pin-plan in CI to block unpinned action tags on pull requests.",
    ],
    faqs: [
      {
        q: "Should first-party actions/* also be pinned to commit SHAs?",
        a: "Yes. High-security repositories pin both third-party and first-party actions to 40-character commit SHAs to guarantee immutable execution.",
      },
      {
        q: "How does ActionGuard handle local ./actions references?",
        a: "Local composite actions starting with ./ are exempted from remote SHA pinning checks while still auditing their run steps.",
      },
    ],
  },
  {
    slug: "github-actions-script-injection",
    title: "GitHub Actions Script Injection: Eliminate ${{ github.event.* }} RCE in run: Blocks",
    description:
      "Catch untrusted PR title, issue body, branch name, and commit message interpolations inside GitHub Actions shell scripts before attackers inject commands.",
    summary:
      "Interpolating ${{ github.event.pull_request.title }} or ${{ github.head_ref }} directly in a run: block lets attackers break out of shell quotes with $(...) or backticks.",
    competitor: "ShellCheck on standalone .sh files",
    competitorRule:
      "ShellCheck sees literal ${{ ... }} template strings after or outside YAML context and misses GitHub Actions expression injection.",
    pitfalls: [
      "Direct ${{ github.event.issue.title }} or comment.body inside run: executes arbitrary bash.",
      "Using ${{ github.head_ref }} in echo or git commands allows branch-name command injection.",
      "Writing unsanitized event strings to $GITHUB_ENV lets attackers overwrite PATH or LD_PRELOAD.",
    ],
    rows: [
      ["Expression Audit", "Scans 14 untrusted github.event.* contexts in run:", "Misses YAML template expansion"],
      ["Safe Rewrite", "Guides binding expressions via env: variables", "Generic syntax warnings"],
      ["Speed", "< 5 ms zero-network deterministic check", "Slow LLM or container scanners"],
    ],
    takeaways: [
      "Assign untrusted github.event.* values to an env: key and quote \"$VAR\" inside run:.",
      "Never write raw user-supplied strings into $GITHUB_ENV or $GITHUB_PATH.",
      "Gate workflow edits with ActionGuard before merging AI-generated CI changes.",
    ],
    faqs: [
      {
        q: "Why is binding to env: safer than inline ${{ ... }}?",
        a: "When passed through env:, GitHub passes the string as an environment variable value rather than substituting it into shell source code prior to bash parsing.",
      },
      {
        q: "Which GitHub context fields are attacker-controlled?",
        a: "Issue titles/bodies, PR titles/bodies, review comments, head_ref branch names, commit messages, and sender inputs from external contributors.",
      },
    ],
  },
  {
    slug: "github-actions-permissions-least-privilege",
    title: "GitHub Actions Least-Privilege Permissions: Block write-all and Token Overreach",
    description:
      "Audit missing permissions: blocks, write-all tokens, and persist-credentials leaks across CI/CD workflows.",
    summary:
      "Legacy GitHub repositories often default GITHUB_TOKEN to read-write across contents, packages, and actions unless workflows explicitly lock permissions down to contents: read.",
    competitor: "Org-wide manual settings clicks",
    competitorRule:
      "Even when workflows declare permissions, AI agents frequently emit permissions: write-all to silence a 403 error.",
    pitfalls: [
      "Using permissions: write-all grants every third-party action write access to releases and code.",
      "Omitting top-level permissions leaves older repositories exposed to permissive default tokens.",
      "Leaving actions/checkout persist-credentials enabled keeps the token inside .git/config on disk.",
    ],
    rows: [
      ["Token Scoping", "Checks top-level & job-level permissions blocks", "Silent default fallback"],
      ["Checkout Guard", "Flags missing persist-credentials: false", "Ignored by default templates"],
      ["Compliance", "Emits ready-to-paste minimal YAML patch", "Trial-and-error 403 debugging"],
    ],
    takeaways: [
      "Always set top-level permissions: contents: read and elevate single jobs only when required.",
      "Ban permissions: write-all in pre-merge CI policy checks.",
      "Add persist-credentials: false to actions/checkout in test and lint jobs.",
    ],
    faqs: [
      {
        q: "What should the default workflow permissions block look like?",
        a: "Set permissions: { contents: read } at workflow root, then grant write scopes (such as pull-requests: write or id-token: write) only on the specific job that needs them.",
      },
      {
        q: "Does ActionGuard flag missing permissions blocks?",
        a: "Yes. Missing top-level permissions triggers a least-privilege recommendation with an exact YAML snippet.",
      },
    ],
  },
  {
    slug: "github-actions-timeout-billing-guard",
    title: "GitHub Actions Timeout & Billing Guard: Prevent 6-Hour Hung Runner Bill Spikes",
    description:
      "Detect missing timeout-minutes on jobs, self-hosted runner exposure on public PRs, and runaway CI billing traps.",
    summary:
      "GitHub Actions defaults every job to 360 minutes (6 hours), so a single hung Playwright server or infinite retry loop burns runner minutes overnight.",
    competitor: "Monthly billing invoice alerts",
    competitorRule:
      "Default 360-minute timeouts never fail fast when a dev server stays open in CI, draining paid runner quotas silently.",
    pitfalls: [
      "Jobs without timeout-minutes hang for 6 full hours on stalled background processes.",
      "Using runs-on: self-hosted on public pull_request triggers lets external PRs persist malware on your runner.",
      "Missing concurrency: cancel-in-progress wastes paid minutes re-running superseded commits.",
    ],
    rows: [
      ["Billing Protection", "Flags every job missing timeout-minutes", "Bills after 360-min hang"],
      ["Runner Exposure", "Blocks self-hosted runners on untrusted PR events", "No static YAML guard"],
      ["Cost", "$0.002 Base USDC or $19 lifetime MIT kit", "Burned macOS/GPU runner bills"],
    ],
    takeaways: [
      "Set timeout-minutes: 15 (or appropriate bound) on every GitHub Actions job.",
      "Never attach runs-on: self-hosted to public pull_request or issue_comment workflows.",
      "Add concurrency groups with cancel-in-progress: true on PR test pipelines.",
    ],
    faqs: [
      {
        q: "What is GitHub Actions default job timeout?",
        a: "360 minutes (6 hours) per job if timeout-minutes is omitted.",
      },
      {
        q: "Why are self-hosted runners dangerous on public repos?",
        a: "Anyone opening a pull request can execute arbitrary workflow steps on the persistent host machine, accessing local caches, network metadata, and other jobs.",
      },
    ],
  },
];
