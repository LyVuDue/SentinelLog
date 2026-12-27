#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const { analyzeLogs, renderIncidentHtml, renderMitreNavigatorLayer } = require("./engine");

const args = process.argv.slice(2);
if (!args.length || args.includes("-h") || args.includes("--help")) {
  console.log("Usage: node cli.js <logfile> [--json] [--html incident.html] [--navigator layer.json] [--brute 5] [--fuzz 8] [--window 60]");
  process.exit(0);
}

const used = new Set();
function getVal(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || !args[idx + 1]) return null;
  used.add(idx); used.add(idx + 1);
  return args[idx + 1];
}
const htmlOut = getVal("--html");
const navOut = getVal("--navigator");
const bruteStr = getVal("--brute");
const fuzzStr = getVal("--fuzz");
const winStr = getVal("--window");
const positional = args.filter((a, i) => !used.has(i) && !a.startsWith("-"));
const fp = positional[0];

if (!fp || !fs.existsSync(fp)) {
  console.error(`[ERROR] File not found: ${fp || "(missing)"}`);
  process.exit(3);
}
if (fs.statSync(fp).isDirectory()) {
  console.error(`[ERROR] Expected a log file, got directory: ${fp}`);
  process.exit(3);
}

const report = analyzeLogs(fs.readFileSync(fp, "utf8"), {
  bruteThreshold: bruteStr ? Number(bruteStr) : 5,
  scan404Threshold: fuzzStr ? Number(fuzzStr) : 8,
  windowSeconds: winStr ? Number(winStr) : 60,
});
if (htmlOut) fs.writeFileSync(htmlOut, renderIncidentHtml(report), "utf8");
if (navOut) fs.writeFileSync(navOut, JSON.stringify(renderMitreNavigatorLayer(report), null, 2), "utf8");

if (args.includes("--json")) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`\n=== SentinelLog SOC Analysis ===`);
  console.log(`Parsed: ${report.meta.parsedLines} events (Web: ${report.meta.webEvents}, SSH: ${report.meta.sshEvents}) | Alerts: ${report.alerts.length}`);
  console.log(`Critical: ${report.counts.CRITICAL} | High: ${report.counts.HIGH} | Medium: ${report.counts.MEDIUM}`);
  for (const a of report.alerts.slice(0, 15)) {
    console.log(`  [${a.severity}] ${a.id} (${a.mitre}) ${a.ip} — ${a.title}`);
  }
}
process.exit(report.counts.CRITICAL > 0 || report.counts.HIGH > 0 ? 2 : 0);
