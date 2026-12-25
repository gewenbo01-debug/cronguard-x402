# CronGuard x402 — Installation & Agent Guide

## Remote Streamable HTTP MCP (No API Key Required)
URL: `https://cronguard.psyverse.fun/mcp`

## Local Zero-Network CLI & stdio MCP
```bash
npx -y github:gewenbo01-debug/cronguard-x402 --stdio
npx -y github:gewenbo01-debug/cronguard-x402 --audit --sample
npx -y github:gewenbo01-debug/cronguard-x402 --audit /etc/anacrontab
```

## Paid x402 Base USDC Endpoints
- `POST https://cronguard.psyverse.fun/api/persistence/audit` ($0.002 Base USDC)
- `POST https://cronguard.psyverse.fun/api/persistence/diff` ($0.003 Base USDC)
- `GET https://cronguard.psyverse.fun/api/persistence/fixtures` ($0.002 Base USDC)
