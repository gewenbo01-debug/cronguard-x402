import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditPersistence,
  diffPersistenceBaselines,
  generatePersistenceFixtures,
  getSampleAudit,
  getSampleDiff,
  validateAuditInput,
  validateDiffInput,
} from "../src/persistenceEngine.js";
import { handleMcpRequest, MCP_TOOLS } from "../src/mcp.js";
import { routeRequest } from "../src/router.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  evaluateTransferReceipt,
  signKitToken,
  verifyKitToken,
} from "../src/txVerifier.js";
import { CRONGUARD_GUIDES } from "../src/config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

// 1. Deterministic persistence engine across all 5 fixtures
const fixturesRes = generatePersistenceFixtures({ scenario: "all" });
assert.equal(fixturesRes.count, 5);
for (const fx of fixturesRes.fixtures) {
  const res = auditPersistence(fx.input);
  assert.equal(res.verdict, fx.expectedVerdict, `Fixture ${fx.scenario} verdict mismatch`);
}

const anacronFail = getSampleAudit("anacrontab_backdoor_drop");
assert.equal(anacronFail.detectedFormat, "anacrontab");
assert.equal(anacronFail.verdict, "FAIL");
assert.ok(anacronFail.findings.some((f) => f.ruleId === "REMOTE_FETCH_PIPE_SHELL"));

const systemdFail = getSampleAudit("systemd_ld_preload_implant");
assert.equal(systemdFail.detectedFormat, "systemd");
assert.equal(systemdFail.verdict, "FAIL");
assert.ok(systemdFail.findings.some((f) => f.ruleId === "LD_PRELOAD_HIJACK"));

const launchdFail = getSampleAudit("macos_launchagent_beacon");
assert.equal(launchdFail.detectedFormat, "launchd");
assert.equal(launchdFail.verdict, "FAIL");
assert.ok(launchdFail.findings.some((f) => f.ruleId === "BASE64_DECODE_EXEC"));

const cleanPass = getSampleAudit("clean_hardened_anacron");
assert.equal(cleanPass.verdict, "PASS");
assert.equal(cleanPass.riskScore, 0);

const diffRes = getSampleDiff();
assert.equal(diffRes.verdict, "FAIL");
assert.equal(diffRes.driftDetected, true);
assert.ok(diffRes.metrics.addedCount >= 2);

assert.equal(validateAuditInput({ content: "" }).ok, false);
assert.equal(validateDiffInput({ baseline: "", current: "x" }).ok, false);

// 2. ZIP & 5-chain USDC/USDT verifier
const fullZip = buildZipBuffer();
assert.equal(fullZip.subarray(0, 2).toString("utf8"), "PK");
const sampleZip = buildSampleZipBuffer();
assert.equal(sampleZip.subarray(0, 2).toString("utf8"), "PK");

const tok = signKitToken({ txHash: "0x" + "c".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);

const baseOk = evaluateTransferReceipt({
  chainKey: "base",
  receipt: {
    status: "0x1",
    logs: [
      {
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        topics: [
          "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
          "0x0000000000000000000000001111111111111111111111111111111111111111",
          "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
        ],
        data: "0x" + (19_000_000n).toString(16),
      },
    ],
  },
});
assert.equal(baseOk.ok, true);
assert.equal(baseOk.amountUsd, 19);

// 3. MCP Tools & Read-Only Annotations
const mcpList = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" });
assert.equal(mcpList.result.tools.length, MCP_TOOLS.length);
for (const tool of mcpList.result.tools) {
  assert.equal(tool.annotations.readOnlyHint, true);
  assert.equal(tool.inputSchema.additionalProperties, false);
}
const mcpCall = await handleMcpRequest({
  jsonrpc: "2.0",
  id: 2,
  method: "tools/call",
  params: { name: "audit_persistence_config", arguments: { sample: true } },
});
assert.ok(mcpCall.result.content[0].text.includes("REMOTE_FETCH_PIPE_SHELL"));

// 4. HTTP Router end-to-end checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/audit",
    "/api/sample/diff",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/report?scenario=anacrontab_backdoor_drop",
    "/badge.svg?scenario=anacrontab_backdoor_drop",
    `/guides/${CRONGUARD_GUIDES[0].slug}`,
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `Expected 200 for ${p}, got ${r.status}`);
    const rh = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(rh.status, 200, `Expected HEAD 200 for ${p}, got ${rh.status}`);
  }

  for (const paidPath of ["/api/persistence/audit", "/api/persistence/diff", "/api/persistence/fixtures"]) {
    const r = await fetch(`${base}${paidPath}`, { method: paidPath.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `Expected 402 on ${paidPath}`);
    assert.ok(r.headers.get("payment-required"), `Missing PAYMENT-REQUIRED on ${paidPath}`);
  }

  const dlRes = await fetch(`${base}/api/download-kit?token=${encodeURIComponent(tok)}`);
  assert.equal(dlRes.status, 200);
  const dlBuf = Buffer.from(await dlRes.arrayBuffer());
  assert.equal(dlBuf.subarray(0, 2).toString("utf8"), "PK");

  // 5. CLI stdio MCP + sample audit check
  const cliStdio = spawnSync("node", ["bin/cli.mjs", "--stdio"], {
    cwd: ROOT_DIR,
    input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }) + "\n",
    encoding: "utf8",
  });
  assert.equal(cliStdio.status, 0);
  assert.ok(cliStdio.stdout.includes("audit_persistence_config"));

  const cliSample = spawnSync("node", ["bin/cli.mjs", "--audit", "--sample"], {
    cwd: ROOT_DIR,
    encoding: "utf8",
  });
  assert.equal(cliSample.status, 0);
  assert.ok(cliSample.stdout.includes("anacrontab_backdoor_drop"));

  console.log("ALL CRONGUARD X402 TESTS PASSED");
} finally {
  server.close();
}
