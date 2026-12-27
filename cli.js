#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { analyzeLogs, renderIncidentHtml } = require("./engine");

const args = process.argv.slice(2);
if (!args.length || args.includes("-h")) {
  console.log("Usage: node cli.js <logfile> [--json] [--html incident.html]");
  process.exit(0);
}
const fp = args[0];
if (!fs.existsSync(fp)) {
  console.error(`[ERROR] File not found: ${fp}`);
  process.exit(3);
}
const report = analyzeLogs(fs.readFileSync(fp, "utf8"));
const htmlIdx = args.indexOf("--html");
if (htmlIdx !== -1 && args[htmlIdx + 1]) {
  fs.writeFileSync(args[htmlIdx + 1], renderIncidentHtml(report), "utf8");
}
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
