#!/usr/bin/env node
import fs from "node:fs";
import readline from "node:readline";
import {
  auditPersistence,
  diffPersistenceBaselines,
  generatePersistenceFixtures,
  getSampleAudit,
} from "../src/persistenceEngine.js";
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
  const idx = args.indexOf("--audit");
  const targetFile = args[idx + 1];
  if (args.includes("--sample") || !targetFile || targetFile.startsWith("--")) {
    console.log(JSON.stringify(getSampleAudit(getArg("--scenario", "anacrontab_backdoor_drop")), null, 2));
  } else {
    const out = auditPersistence({
      content: fs.readFileSync(targetFile, "utf8"),
      format: getArg("--format", "auto"),
      sourcePath: targetFile,
    });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "FAIL") process.exitCode = 1;
  }
} else if (args.includes("--diff")) {
  const idx = args.indexOf("--diff");
  const baseFile = args[idx + 1];
  const curFile = args[idx + 2];
  if (!baseFile || !curFile) {
    console.error("Usage: cronguard-x402 --diff <baseline_file> <current_file>");
    process.exit(2);
  }
  const out = diffPersistenceBaselines({
    baseline: fs.readFileSync(baseFile, "utf8"),
    current: fs.readFileSync(curFile, "utf8"),
    format: getArg("--format", "auto"),
  });
  console.log(JSON.stringify(out, null, 2));
  if (out.verdict === "FAIL") process.exitCode = 1;
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generatePersistenceFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`CronGuard x402 CLI (https://cronguard.psyverse.fun)
Usage:
  cronguard-x402 --stdio
  cronguard-x402 --audit <file> [--format auto|anacrontab|crontab|systemd|launchd|github_action|shell_rc]
  cronguard-x402 --audit --sample [--scenario anacrontab_backdoor_drop]
  cronguard-x402 --diff <baseline_file> <current_file>
  cronguard-x402 --fixtures [all|anacrontab_backdoor_drop|...]`);
}
