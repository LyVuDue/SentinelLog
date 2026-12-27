"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { analyzeLogs, renderIncidentHtml } = require("./engine");

test("detects SQLi, CMDi, LFI, XSS, Sensitive probe, Scanner, Fuzzing, and SSH Compromise on demo log", () => {
  const sample = fs.readFileSync(path.join(__dirname, "samples", "demo-attack.log"), "utf8");
  const report = analyzeLogs(sample);

  assert.ok(report.meta.webEvents >= 18);
  assert.ok(report.meta.sshEvents === 7);

  const ids = new Set(report.alerts.map((a) => a.id));
  for (const expected of ["WEB-SQLI", "WEB-CMDI", "WEB-LFI", "WEB-XSS", "WEB-SENSITIVE", "WEB-SCANNER", "WEB-FUZZ", "SSH-BRUTE", "SSH-COMPROMISE"]) {
    assert.ok(ids.has(expected), `Expected alert ${expected} to be detected`);
  }

  assert.ok(report.counts.CRITICAL >= 3);
  assert.ok(report.topIps.length >= 3);
  assert.ok(report.byTactic["Initial Access"] >= 1);
  assert.ok(report.byTactic["Credential Access"] >= 1);
  assert.ok(report.defenseRules.blockedIps.length >= 3);
  assert.ok(report.defenseRules.iptables.includes("iptables -I INPUT -s"));
  assert.ok(report.defenseRules.nginx.includes("deny "));
});

test("produces zero alerts for benign traffic", () => {
  const clean = [
    '10.0.0.5 - - [27/Dec/2026:09:00:01 +0700] "GET /index.html HTTP/1.1" 200 2048 "-" "Mozilla/5.0"',
    'Dec 27 09:01:00 srv sshd[900]: Accepted publickey for admin from 10.0.0.5 port 51200 ssh2',
  ].join("\n");
  const report = analyzeLogs(clean);
  assert.equal(report.alerts.length, 0);
  assert.equal(report.meta.parsedLines, 2);
});

test("parses Ubuntu 24.04 ISO-8601 auth.log timestamps and double-encoded LFI", () => {
  const logs = [
    '198.51.100.5 - - [27/Dec/2026:09:00:01 +0700] "GET /dl?f=%252e%252e%252fetc%252fpasswd HTTP/1.1" 403 120 "-" "Mozilla"',
    '2026-12-27T09:01:01.123456+07:00 srv sshd[100]: Failed password for root from 203.0.113.9 port 40001 ssh2',
    '2026-12-27T09:01:02.123456+07:00 srv sshd[100]: Failed password for root from 203.0.113.9 port 40002 ssh2',
    '2026-12-27T09:01:03.123456+07:00 srv sshd[100]: Failed password for root from 203.0.113.9 port 40003 ssh2',
    '2026-12-27T09:01:04.123456+07:00 srv sshd[100]: Failed password for root from 203.0.113.9 port 40004 ssh2',
    '2026-12-27T09:01:05.123456+07:00 srv sshd[100]: Failed password for root from 203.0.113.9 port 40005 ssh2',
  ].join("\n");
  const report = analyzeLogs(logs);
  const ids = new Set(report.alerts.map((a) => a.id));
  assert.ok(ids.has("WEB-LFI"));
  assert.ok(ids.has("SSH-BRUTE"));
});

test("renders incident HTML report safely", () => {
  const report = analyzeLogs('1.2.3.4 - - [27/Dec/2026:09:00:01 +0700] "GET /?x=<script>alert(1)</script> HTTP/1.1" 200 10 "-" "Mozilla"');
  const html = renderIncidentHtml(report);
  assert.ok(html.includes("SentinelLog"));
  assert.ok(!html.includes("<script>alert(1)</script>"));
});
