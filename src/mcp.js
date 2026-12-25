import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditPersistence,
  diffPersistenceBaselines,
  generatePersistenceFixtures,
  getSampleAudit,
  getSampleDiff,
  validateAuditInput,
  validateDiffInput,
} from "./persistenceEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_persistence_config",
    description:
      "Audit an /etc/anacrontab, crontab, systemd .service/.timer, macOS launchd .plist, shell rc, or GitHub Actions workflow for backdoor persistence, curl|sh, reverse shells, LD_PRELOAD, and /dev/shm payloads.",
    annotations: {
      title: "Host & CI Persistence Backdoor Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", description: "Raw persistence file text (anacrontab, crontab, systemd, plist, yaml)" },
        format: {
          type: "string",
          enum: ["auto", "anacrontab", "crontab", "systemd", "launchd", "shell_rc", "github_action"],
          description: "Optional explicit format (default auto)",
        },
        sourcePath: { type: "string", description: "Optional source path label (e.g. /etc/anacrontab)" },
        sample: { type: "boolean", description: "Return calibrated anacrontab backdoor audit sample" },
      },
    },
  },
  {
    name: "diff_persistence_baseline",
    description:
      "Compare a golden persistence baseline snapshot against a current snapshot to detect unauthorized added/edited cron, systemd, or launchd entries.",
    annotations: {
      title: "Persistence Baseline Drift Diff",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        baseline: { type: "string", description: "Known-good golden persistence snapshot text" },
        current: { type: "string", description: "Current host persistence snapshot text" },
        format: { type: "string", description: "Optional format override (default auto)" },
        sample: { type: "boolean", description: "Return calibrated baseline drift sample" },
      },
    },
  },
  {
    name: "generate_persistence_fixtures",
    description:
      "Generate deterministic regression test fixtures for host/CI persistence backdoors (anacrontab drop, systemd LD_PRELOAD, macOS launchd beacon, GH Actions secret exfil, clean baseline).",
    annotations: {
      title: "Persistence Backdoor Chaos Fixtures",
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
            "anacrontab_backdoor_drop",
            "systemd_ld_preload_implant",
            "macos_launchagent_beacon",
            "github_actions_supplychain_pwn",
            "clean_hardened_anacron",
          ],
          description: "Fixture scenario to generate (default all)",
        },
      },
    },
  },
  {
    name: "get_cronguard_health",
    description: "Check CronGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "CronGuard Service Health",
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

    if (name === "get_cronguard_health") {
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

    if (name === "generate_persistence_fixtures") {
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/persistence/fixtures",
        amountAtomic: PRICING.fixturesAtomic,
        description: "Persistence backdoor regression fixtures",
        runner: async () => generatePersistenceFixtures({ scenario: args.scenario || "all" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "diff_persistence_baseline") {
      if (args.sample || (!args.baseline && !args.current)) {
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(getSampleDiff(), null, 2) }],
        });
      }
      const v = validateDiffInput(args);
      if (!v.ok) return jsonRpcError(id, -32602, v.error);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/persistence/diff",
        amountAtomic: PRICING.diffAtomic,
        description: "Persistence baseline drift diff",
        runner: async () => diffPersistenceBaselines(args),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_persistence_config") {
      if (args.sample || !args.content) {
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(getSampleAudit("anacrontab_backdoor_drop"), null, 2) }],
        });
      }
      const v = validateAuditInput(args);
      if (!v.ok) return jsonRpcError(id, -32602, v.error);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/persistence/audit",
        amountAtomic: PRICING.auditAtomic,
        description: "Host/CI persistence backdoor audit",
        runner: async () => auditPersistence(args),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
