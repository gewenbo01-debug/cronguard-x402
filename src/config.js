export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/cronguard-x402";
export const SERVICE_NAME = "CronGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://cronguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/cronguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/cronguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/cronguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "cronguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditUsd: 0.002,
  auditAtomic: "2000",
  diffUsd: 0.003,
  diffAtomic: "3000",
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
  { mode: "audit", scenario: "anacrontab_backdoor_drop", label: "Compromised /etc/anacrontab & /dev/shm Payload (FAIL)" },
  { mode: "audit", scenario: "systemd_ld_preload_implant", label: "Systemd Service with LD_PRELOAD Implant (FAIL)" },
  { mode: "audit", scenario: "macos_launchagent_beacon", label: "macOS LaunchAgent Base64 Beacon (FAIL)" },
  { mode: "audit", scenario: "github_actions_supplychain_pwn", label: "GitHub Actions pull_request_target Secret Exfil (FAIL)" },
  { mode: "audit", scenario: "clean_hardened_anacron", label: "Hardened /etc/anacrontab Baseline (PASS)" },
  { mode: "diff", scenario: "baseline_drift", label: "Baseline Drift: Detect Newly Injected Cron Job (FAIL)" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 Persistence Chaos Fixtures" },
];

export const CRONGUARD_GUIDES = [
  {
    slug: "audit-anacron-and-crontab-for-upstream-backdoors",
    title: "Audit /etc/anacrontab and Crontab Jobs After the Upstream Anacron Backdoor",
    description:
      "Deterministic checklist and zero-network scanner to detect malicious anacron, cron.daily, LD_PRELOAD, and curl-pipe-sh persistence implants in under 5ms.",
    summary:
      "When an upstream scheduler like anacron or a cron-triggered script is compromised, attackers rarely announce themselves with noisy CPU spikes. Instead, they hide one-line fetch-and-exec hooks, /dev/shm payloads, or PATH overrides inside /etc/anacrontab, /etc/cron.d, and user crontabs.",
    competitor: "Manual grep & eye-balling",
    competitorRule:
      "Manual grep misses obfuscated base64 pipelines, non-standard PATH shadowing, and subtle /var/tmp or /dev/shm stage-2 paths across multiple cron directories.",
    pitfalls: [
      "Checking only `crontab -l` misses `/etc/anacrontab`, `/etc/cron.d/*`, and `/etc/cron.daily/*` system-level runners.",
      "Modified `PATH=` or `SHELL=` directives at the top of a crontab hijack legitimate `run-parts` binaries without changing the job line.",
      "Base64-decoded strings or `python3 -c` one-liners bypass naive `curl | sh` keyword greps.",
    ],
    rows: [
      ["Audit Latency", "< 5 ms deterministic AST-lite rules", "20-60 min SSH manual inspection"],
      ["Obfuscation Detection", "Catches base64, eval, /dev/tcp, LD_PRELOAD", "Requires custom regex per host"],
      ["Baseline Drift Receipt", "SHA-256 normalized manifest diff", "No reproducible cryptographic hash"],
      ["Automation Cost", "$0.002 Base USDC (or $19 MIT kit)", "Repeated manual engineer hours"],
    ],
    faqs: [
      {
        q: "Does CronGuard require root SSH access or agent installation on my server?",
        a: "No. You can inspect exported text configs in memory via API/MCP or run the zero-network CLI locally (`npx -y github:gewenbo01-debug/cronguard-x402 --audit /etc/anacrontab`) without sending sensitive host files over the wire.",
      },
      {
        q: "Which cron and anacron persistence tricks does CronGuard flag?",
        a: "It catches curl/wget piped to shells, /dev/tcp and netcat reverse shells, LD_PRELOAD environment hijacks, /tmp or /dev/shm execution paths, PATH/SHELL tampering, and base64-encoded stagers.",
      },
      {
        q: "Can anacron jobs execute cleanly if they run absolute system binaries?",
        a: "Yes. Standard /usr/bin or /usr/local/sbin run-parts entries with clean PATH and no obfuscated shell constructs score 100/100 PASS.",
      },
      {
        q: "How do I monitor for unexpected changes to /etc/anacrontab over time?",
        a: "Use POST /api/persistence/diff (or `--diff baseline.txt current.txt`) to compare normalized SHA-256 job fingerprints against a known-good golden image.",
      },
      {
        q: "Does CronGuard store uploaded crontab or systemd unit contents?",
        a: "No. Every payload is evaluated statelessly in RAM and discarded immediately after returning findings and a SHA-256 receipt.",
      },
    ],
  },
  {
    slug: "detect-systemd-service-and-timer-persistence-implants",
    title: "Detect Rogue Systemd Services, Timers, and LD_PRELOAD Implants Before Prod Incident",
    description:
      "Inspect systemd .service and .timer units deterministically for hidden ExecStartPre downloaders, LD_PRELOAD library injection, and /tmp execution.",
    summary:
      "Systemd units and timers are a favorite persistence layer on Ubuntu and Debian servers because legitimate services restart silently on boot. Auditing ExecStart, ExecStartPre, Environment=LD_PRELOAD, and capability lines catches backdoors before lateral movement.",
    competitor: "systemctl list-units",
    competitorRule:
      "`systemctl list-units` only shows unit names and running state; an attacker naming a unit `systemd-journald-sync.service` looks completely normal without parsing its unit directives.",
    pitfalls: [
      "Attackers bury malicious downloaders inside `ExecStartPre=` while keeping `ExecStart=` benign.",
      "`Environment=\"LD_PRELOAD=/tmp/.lib.so\"` injects shared libraries into trusted system binaries.",
      "World-writable paths like `/tmp`, `/var/tmp`, or `/dev/shm` inside `ExecStart=` indicate unverified drop-in payloads.",
    ],
    rows: [
      ["Directive Parsing", "Audits ExecStart, ExecStartPre, Environment", "Unit name & active state only"],
      ["LD_PRELOAD Catch", "Instant CRITICAL flag", "Invisible in unit status"],
      ["Baseline Diffing", "Pinpoints added/edited unit directives", "Manual `diff` across /etc/systemd"],
      ["Cost", "$0.002 Base USDC or $19 self-host", "Hours of incident triage"],
    ],
    faqs: [
      {
        q: "How does CronGuard inspect systemd unit files without executing them?",
        a: "CronGuard parses INI-style systemd sections and evaluates every Exec* and Environment* directive purely as static text in under 5ms.",
      },
      {
        q: "Why is ExecStartPre a common persistence hiding spot?",
        a: "Operations teams often inspect only the main ExecStart command during quick reviews, overlooking ExecStartPre scripts that run as root immediately beforehand.",
      },
      {
        q: "Does CronGuard flag custom hardening flags like ProtectSystem=strict?",
        a: "No. Hardening directives increase trust and pass cleanly, while risky configurations like running /tmp scripts as User=root are flagged.",
      },
      {
        q: "Can AI SRE agents call this check via MCP before approving server changes?",
        a: "Yes. Connect https://cronguard.psyverse.fun/mcp to any MCP host and call `audit_persistence_config` with readOnlyHint enabled.",
      },
      {
        q: "What is included in the $19 self-hosted hardening kit?",
        a: "It ships 6 zero-dependency MIT files including a Linux/macOS baseline collector script, Python sha256 drift monitor, GitHub Action PR gate, and Node SDK.",
      },
    ],
  },
  {
    slug: "macos-launchd-plist-backdoor-and-beacon-scanner",
    title: "Scan macOS LaunchAgents and LaunchDaemons (.plist) for Hidden Persistence Beacons",
    description:
      "Deterministic audit for macOS ~/Library/LaunchAgents and /Library/LaunchDaemons XML plists catching RunAtLoad curl-bash, osascript, and base64 implants.",
    summary:
      "Developer laptops running macOS are prime targets for supply-chain compromises that install silent XML plists under ~/Library/LaunchAgents. CronGuard audits ProgramArguments, StartInterval, RunAtLoad, and KeepAlive directives without running launchctl.",
    competitor: "launchctl list",
    competitorRule:
      "`launchctl list` prints hundreds of Apple labels and PIDs, hiding third-party osascript or python -c beacons inside noisy output.",
    pitfalls: [
      "XML plists split `bash -c` payloads across multiple `<string>` tags in `ProgramArguments`, defeating single-line grep.",
      "`RunAtLoad` paired with `KeepAlive` respawns killed backdoors within seconds.",
      "`osascript -e` or hidden `~/.local/share/.*` binaries evade casual Finder inspections.",
    ],
    rows: [
      ["Plist Token Joining", "Joins `<string>` array args before scanning", "Fails on multi-line XML arrays"],
      ["macOS Coverage", "LaunchAgents + LaunchDaemons + zshrc", "Linux-only tools skip plists"],
      ["Zero Network CLI", "Run offline on your own Mac", "Cloud agents require uploading files"],
      ["Price", "$0.002 x402 or Free CLI sample", "Commercial EDR $15+/endpoint/mo"],
    ],
    faqs: [
      {
        q: "How does CronGuard analyze multi-line `<array><string>` commands in plists?",
        a: "The parser extracts `<string>` elements inside `ProgramArguments` and joins them into the reconstructed command string before checking obfuscation and path signatures.",
      },
      {
        q: "Can I scan my local ~/Library/LaunchAgents without uploading anything?",
        a: "Yes. Run `npx -y github:gewenbo01-debug/cronguard-x402 --audit ~/Library/LaunchAgents/com.example.plist` offline on your machine.",
      },
      {
        q: "Why are RunAtLoad + KeepAlive flagged alongside suspicious commands?",
        a: "Legitimate updaters rarely run base64 decoders or `/tmp` shell pipelines on boot with automatic respawn; the combination elevates riskScore to CRITICAL.",
      },
      {
        q: "Does it also audit `.zshrc` and `.bash_profile` hooks?",
        a: "Yes. Format `shell_rc` (or `auto`) detects `PROMPT_COMMAND`, `precmd`, `alias sudo=`, and `authorized_keys` modifications.",
      },
      {
        q: "What receipt format is returned?",
        a: "Every audit returns `riskScore`, `verdict`, `findings[]`, `baselineFingerprint`, and a deterministic `receiptSha256`.",
      },
    ],
  },
  {
    slug: "github-actions-pull-request-target-and-cron-ci-audit",
    title: "Block GitHub Actions pull_request_target Secret Leaks and Unpinned Supply-Chain Triggers",
    description:
      "Static workflow auditor for .github/workflows/*.yml catching unpinned third-party actions, curl-pipe-sh steps, and PR head checkout exploits.",
    summary:
      "Scheduled CI workflows (`on: schedule`) and `pull_request_target` pipelines hold repository write tokens and deployment secrets. One unpinned `@v3` action tag or unsafe PR checkout turns a fork PR into an instant secret exfiltration channel.",
    competitor: "YAML Syntax Validators",
    competitorRule:
      "YAML linters validate indentation and schema keys cleanly even when a workflow checks out untrusted PR code with privileged tokens.",
    pitfalls: [
      "`uses: owner/action@v4` mutable tags can be repointed upstream without changing your repo.",
      "`pull_request_target` combined with `github.event.pull_request.head.sha` runs fork code with repo secrets.",
      "`curl ... | bash` installers inside `run:` steps bypass lockfile integrity.",
    ],
    rows: [
      ["SHA Pin Verification", "Flags non-40-hex `uses:` tags", "Ignored by YAML parsers"],
      ["PR Target Exploits", "Detects head checkout + secrets context", "Silent vulnerability in CI"],
      ["Scheduled Cron Guard", "Audits `on: schedule` + script runners", "Unmonitored background jobs"],
      ["Integration", "GitHub Action + MCP + x402 API", "Manual security review"],
    ],
    faqs: [
      {
        q: "Why should third-party GitHub Actions be pinned to full 40-char commit SHAs?",
        a: "Semantic tags like `@v4` are mutable git references; if an upstream maintainer account or repo is compromised, workflows pull the backdoored code automatically.",
      },
      {
        q: "Does CronGuard flag official `actions/checkout` if unpinned?",
        a: "It surfaces unpinned tags as LOW/MEDIUM advisories while escalating third-party `curl|bash` and `pull_request_target` secret exposure to CRITICAL.",
      },
      {
        q: "Can CronGuard audit scheduled CI workflows alongside host crontabs?",
        a: "Yes. Pass `format: 'github_action'` or leave `format: 'auto'` to analyze workflow YAML files automatically.",
      },
      {
        q: "How much does a batch diff or audit cost over x402?",
        a: "Single audits cost $0.002 Base USDC and baseline diffs cost $0.003 Base USDC via standard x402 v2 headers.",
      },
      {
        q: "Can I embed CronGuard directly into PR checks?",
        a: "Yes. The $19 MIT kit includes `03-github-action-pr-gate.yml` ready to drop into `.github/workflows/`.",
      },
    ],
  },
  {
    slug: "cryptographic-baseline-drift-detection-for-vps-hardening",
    title: "Baseline Drift vs Point-in-Time Scanning for Linux VPS & Container Persistence",
    description:
      "Why comparing /etc/anacrontab, systemd units, and LaunchAgents against a SHA-256 golden baseline catches zero-day backdoors missed by signature lists.",
    summary:
      "Even when a backdoor uses an unknown domain or clean-looking binary name, it still has to add or alter an entry in anacrontab, cron, systemd, or shell startup files. Baseline drift diffing catches any unauthorized persistence delta immediately.",
    competitor: "Signature-Only Antivirus",
    competitorRule:
      "Signature-only scanners wait hours or days for threat feeds to publish new malware hashes, missing bespoke supply-chain implants on day zero.",
    pitfalls: [
      "Zero-day backdoors evade known-bad hash databases completely.",
      "Noise from whitespace or comment edits breaks naive `diff` alerts.",
      "Operators lack an auditable before/after fingerprint for incident postmortems.",
    ],
    rows: [
      ["Zero-Day Persistence", "Flags ANY added/modified job vs baseline", "Misses novel binary hashes"],
      ["Noise Filtering", "Normalizes comments & whitespace first", "Breaks on harmless formatting"],
      ["Combined Risk Scoring", "Scores both delta AND payload behavior", "Binary pass/fail only"],
      ["Price", "$0.003 Base USDC / diff (or $19 kit)", "Enterprise FIM agents $50+/node/mo"],
    ],
    faqs: [
      {
        q: "How does baseline diffing work if comments or blank lines change?",
        a: "CronGuard strips comments and normalizes whitespace into canonical job entries before hashing and diffing against the golden baseline.",
      },
      {
        q: "What happens if an attacker edits an existing cron line instead of adding a new one?",
        a: "The canonical entry disappears from the matched set and reappears as an added entry, flagging both the removal and the new suspicious command.",
      },
      {
        q: "Can I use baseline diffing across multiple VPS nodes?",
        a: "Yes. Generate one golden `baselineFingerprint` from your hardened image and compare fleet nodes against it via `POST /api/persistence/diff`.",
      },
      {
        q: "When should I use single-snapshot audit vs baseline diff?",
        a: "Use single-snapshot audit for ad-hoc triage of an unfamiliar host or file; use baseline diff in scheduled monitoring and post-deploy verification.",
      },
      {
        q: "Does the $19 kit include a cron/systemd baseline collector script?",
        a: "Yes. `01-collect-persistence-baseline.sh` and `02-cronguard-drift-monitor.py` snapshot and verify Linux/macOS persistence directories locally.",
      },
    ],
  },
];
