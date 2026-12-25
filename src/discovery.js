import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  CRONGUARD_GUIDES,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { generatePersistenceFixtures, getSampleAudit, getSampleDiff } from "./persistenceEngine.js";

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
      url: `${baseUrl}/api/persistence/audit`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Audit anacrontab, crontab, systemd unit, macOS launchd plist, shell rc, or GitHub Actions workflow for backdoors, LD_PRELOAD, reverse shells, and /dev/shm implants ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditAtomic,
        "Host & CI persistence backdoor audit ($0.002 Base USDC)",
        `${baseUrl}/api/persistence/audit`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/persistence/diff`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Compare current persistence snapshot against a golden baseline to isolate unauthorized added/modified cron, systemd, or launchd entries ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.diffAtomic,
        "Persistence baseline drift audit ($0.003 Base USDC)",
        `${baseUrl}/api/persistence/diff`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/persistence/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated persistence backdoor chaos fixtures (anacrontab drop, systemd LD_PRELOAD, launchd beacon, GH Actions secret exfil, clean hardened baseline) ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated persistence security test fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/persistence/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic Anacron, Cron, Systemd & CI Persistence Auditor`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/audit`,
    resources: [
      `${baseUrl}/api/persistence/audit`,
      `${baseUrl}/api/persistence/diff`,
      `${baseUrl}/api/persistence/fixtures`,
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
      "Detect anacron/cron backdoors, systemd LD_PRELOAD implants, macOS LaunchAgent beacons & GitHub Actions secret exfiltration.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/persistence/audit", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditAtomic },
        { path: "/api/persistence/diff", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.diffAtomic },
        { path: "/api/persistence/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleAudit = getSampleAudit("anacrontab_backdoor_drop");
  const sampleDiff = getSampleDiff();
  const sampleFixtures = generatePersistenceFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic anacron, crontab, systemd, launchd, and GitHub Actions persistence backdoor auditor via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/audit, /api/sample/diff, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002–$0.003). 3. Self-host the $19 CronGuard Hardening Kit via POST /api/verify-tx.`,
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
      "/api/sample/audit": {
        get: {
          operationId: "getSampleAudit",
          summary: "Calibrated offline anacron backdoor audit sample",
          security: [],
          responses: {
            "200": { description: "Sample persistence audit JSON", content: { "application/json": { example: sampleAudit } } },
          },
        },
      },
      "/api/sample/diff": {
        get: {
          operationId: "getSampleDiff",
          summary: "Calibrated offline persistence baseline drift sample",
          security: [],
          responses: {
            "200": { description: "Sample baseline diff JSON", content: { "application/json": { example: sampleDiff } } },
          },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleFixtures",
          summary: "Calibrated persistence backdoor fixtures",
          security: [],
          responses: {
            "200": { description: "Fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
          },
        },
      },
      "/api/persistence/audit": {
        post: {
          operationId: "auditPersistence",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit persistence config for backdoors",
          responses: {
            "200": { description: "Persistence audit JSON", content: { "application/json": { example: sampleAudit } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/persistence/diff": {
        post: {
          operationId: "diffPersistence",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to diff golden baseline vs current snapshot",
          responses: {
            "200": { description: "Persistence drift JSON", content: { "application/json": { example: sampleDiff } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/persistence/fixtures": {
        get: {
          operationId: "getPersistenceFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 persistence backdoor chaos fixtures",
          responses: {
            "200": { description: "Persistence fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic Linux, macOS, and CI persistence & anacron/cron/systemd/launchd backdoor auditor via x402 ($0.002 Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Free Endpoints & Discovery
- Landing & Interactive Scanner: ${baseUrl}/
- MCP Endpoint (Streamable HTTP, 4 read-only tools): ${baseUrl}/mcp
- Free Sample Audit: ${baseUrl}/api/sample/audit
- Free Sample Baseline Diff: ${baseUrl}/api/sample/diff
- Free Sample Kit (2-file ZIP): ${baseUrl}/api/sample-kit
- OpenAPI 3.1 Spec: ${baseUrl}/openapi.json
- x402 Catalog: ${baseUrl}/.well-known/x402.json

## Paid x402 Endpoints (Base Mainnet USDC -> ${PAY_TO_ADDRESS})
- POST ${baseUrl}/api/persistence/audit ($0.002 USDC)
- POST ${baseUrl}/api/persistence/diff ($0.003 USDC)
- GET ${baseUrl}/api/persistence/fixtures ($0.002 USDC)

## Guides
${CRONGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`).join("\n")}

## Self-Hosted MIT Kit & Bundle
- $19 6-File Hardening Kit (5-chain USDC/USDT + PayPal): ${baseUrl}/#kit
- All-Tools Bundle ($59): ${HUB_URL}
`;
}
