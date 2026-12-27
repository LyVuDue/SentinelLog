"use strict";

const fs = require("node:fs");
const path = require("node:path");

/**
 * SentinelLog — Mini-SIEM & Log Threat Detection Engine
 * Parses Nginx/Apache Combined Access Logs & Linux SSH auth.log
 * Supports Sigma-lite declarative YAML rules, Sliding Time-Window Correlation,
 * and MITRE ATT&CK Navigator v4.5 Layer export.
 */

const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function parseLogEpochSec(ts) {
  if (!ts) return null;
  const s = String(ts).trim();
  // 1. Nginx/Apache: 27/Dec/2026:08:15:10 +0700
  const m1 = s.match(/^(\d{1,2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4}|Z)?/);
  if (m1 && MONTHS[m1[2]] !== undefined) {
    const iso = `${m1[3]}-${String(MONTHS[m1[2]] + 1).padStart(2, "0")}-${m1[1].padStart(2, "0")}T${m1[4]}:${m1[5]}:${m1[6]}${m1[7] ? (m1[7] === "Z" ? "Z" : m1[7].slice(0, 3) + ":" + m1[7].slice(3)) : "Z"}`;
    const t = Date.parse(iso);
    if (!Number.isNaN(t)) return Math.floor(t / 1000);
  }
  // 2. ISO-8601
  if (/^\d{4}-\d{2}-\d{2}T/.test(s)) {
    const t = Date.parse(s);
    if (!Number.isNaN(t)) return Math.floor(t / 1000);
  }
  // 3. BSD Syslog: Dec 27 08:20:01
  const m3 = s.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/);
  if (m3 && MONTHS[m3[1]] !== undefined) {
    const d = new Date(Date.UTC(new Date().getUTCFullYear(), MONTHS[m3[1]], Number(m3[2]), Number(m3[3]), Number(m3[4]), Number(m3[5])));
    return Math.floor(d.getTime() / 1000);
  }
  return null;
}

function maxBurstInWindow(epochs, windowSec) {
  if (!epochs.length) return 0;
  const valid = epochs.filter((x) => typeof x === "number").sort((a, b) => a - b);
  if (!valid.length) return epochs.length;
  let best = 1;
  let left = 0;
  for (let right = 0; right < valid.length; right++) {
    while (valid[right] - valid[left] > windowSec) left++;
    if (right - left + 1 > best) best = right - left + 1;
  }
  return best;
}

function parseSigmaLiteYaml(yamlText) {
  if (!yamlText || !String(yamlText).trim()) return [];
  const docs = String(yamlText).replace(/\r\n/g, "\n").split(/^---\s*$/m);
  const compiled = [];
  for (const doc of docs) {
    const lines = doc.split("\n");
    const obj = { keywords: [] };
    let inKeywords = false;
    for (const raw of lines) {
      const t = raw.trim();
      if (!t || t.startsWith("#")) continue;
      if (inKeywords && t.startsWith("- ")) {
        const kw = t.slice(2).trim().replace(/^["']|["']$/g, "");
        if (kw) obj.keywords.push(kw);
        continue;
      }
      inKeywords = false;
      const kv = t.match(/^([a-zA-Z0-9_]+)\s*:\s*(.*)$/);
      if (!kv) continue;
      const [, k, v] = kv;
      if (k === "keywords") {
        inKeywords = true;
      } else {
        obj[k] = v.trim().replace(/^["']|["']$/g, "");
      }
    }
    if (obj.id && obj.keywords.length) {
      const escaped = obj.keywords.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
      const rawLvl = String(obj.level || "HIGH").toUpperCase();
      const normSev = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(rawLvl)
        ? rawLvl
        : rawLvl.startsWith("WARN") ? "MEDIUM" : rawLvl.startsWith("INFO") ? "LOW" : "MEDIUM";
      compiled.push({
        id: obj.id,
        mitre: obj.mitre || "T1190",
        tactic: obj.tactic || "Initial Access",
        severity: normSev,
        title: obj.title || obj.id,
        regex: new RegExp(`(${escaped.join("|")})`, "i"),
        recommendation: obj.recommendation || "Rà soát và chặn mẫu tấn công theo luật Sigma tùy chỉnh.",
      });
    }
  }
  return compiled;
}

function loadDefaultSigmaRules() {
  const fp = path.join(__dirname, "rules", "sigma-custom.yml");
  if (!fs.existsSync(fp)) return [];
  try { return parseSigmaLiteYaml(fs.readFileSync(fp, "utf8")); }
  catch { return []; }
}

const WEB_RULES = [
  {
    id: "WEB-SQLI",
    mitre: "T1190",
    severity: "CRITICAL",
    title: "SQL Injection (SQLi) Attempt",
    regex: /(\bunion\b[\s+%20]+\bselect\b|('|%27)\s*(or|and)\s*('|%27)?1('|%27)?\s*=\s*('|%27)?1|\bsleep\s*\(|\bbenchmark\s*\(|information_schema|xp_cmdshell)/i,
    recommendation: "Sử dụng Prepared Statements / Parameterized Queries, kiểm tra WAF rule và chặn IP nguồn nếu tái diễn.",
  },
  {
    id: "WEB-CMDI",
    mitre: "T1059",
    severity: "CRITICAL",
    title: "OS Command Injection Attempt",
    regex: /(;|\||&&|%3b|%7c)\s*(cat|whoami|id|uname|wget|curl|nc|bash|sh)\b|\$\([^)]+\)|\/bin\/(sh|bash)/i,
    recommendation: "Tuyệt đối không truyền đầu vào người dùng trực tiếp vào shell exec; tách tiến trình và chạy với quyền tối thiểu.",
  },
  {
    id: "WEB-LFI",
    mitre: "T1083",
    severity: "HIGH",
    title: "Path Traversal / Local File Inclusion (LFI)",
    regex: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\/etc\/passwd|\/etc\/shadow|win\.ini|boot\.ini)/i,
    recommendation: "Chuẩn hóa đường dẫn (path.resolve), chỉ cho phép whitelist tên tệp hợp lệ và chặn '..' tại Reverse Proxy/WAF.",
  },
  {
    id: "WEB-XSS",
    mitre: "T1189",
    severity: "HIGH",
    title: "Cross-Site Scripting (XSS) Payload",
    regex: /(<script|%3cscript|onerror\s*=|onload\s*=|javascript:|alert\s*\()/i,
    recommendation: "Encode dữ liệu đầu ra theo ngữ cảnh (HTML/JS), áp dụng Content-Security-Policy (CSP) và cờ HttpOnly cho Cookie.",
  },
  {
    id: "WEB-SENSITIVE",
    mitre: "T1505.003",
    severity: "HIGH",
    title: "Sensitive File / Webshell Probing",
    regex: /(\/\.env\b|\/\.git\/|\/wp-config\.php|\/phpmyadmin|\/(shell|cmd|c99|r57)\.php|\/backup\.sql)/i,
    recommendation: "Chặn truy cập các tệp ẩn (.env, .git) ở cấu hình Nginx/Apache; rà soát máy chủ đảm bảo không tồn tại webshell.",
  },
  {
    id: "WEB-SCANNER",
    mitre: "T1595.002",
    severity: "MEDIUM",
    title: "Automated Vulnerability Scanner Detected",
    regex: /\b(sqlmap|nikto|gobuster|dirb|dirbuster|nmap|masscan|wpscan|acunetix|nuclei|hydra)\b/i,
    recommendation: "Áp dụng Rate Limiting (Nginx limit_req) và Fail2Ban / Firewall chặn tự động các IP quét lỗ hổng.",
  },
];

const IP_ADDR = String.raw`(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{2,39}(?:\.\d{1,3}){0,3})`;
const ACCESS_RE = new RegExp(`^(${IP_ADDR})\\s+\\S+\\s+\\S+\\s+\\[([^\\]]+)\\]\\s+"(\\S+)\\s+([^"]+?)\\s+\\S+"\\s+(\\d{3})\\s+(\\S+)(?:\\s+"([^"]*)"\\s+"([^"]*)")?`);
const SSH_TS = String.raw`(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))`;
const SSH_FAIL_RE = new RegExp(`^(${SSH_TS})\\s+\\S+\\s+sshd\\[\\d+\\]:\\s+Failed\\s+(?:password|publickey)\\s+for\\s+(?:invalid\\s+user\\s+)?(\\S+)\\s+from\\s+(${IP_ADDR})`, "i");
const SSH_OK_RE = new RegExp(`^(${SSH_TS})\\s+\\S+\\s+sshd\\[\\d+\\]:\\s+Accepted\\s+(?:password|publickey)\\s+for\\s+(\\S+)\\s+from\\s+(${IP_ADDR})`, "i");

function safeDecode(s) {
  let out = String(s || "");
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out);
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

function analyzeLogs(rawText, options = {}) {
  const bruteThreshold = Number(options.bruteThreshold || 5);
  const scan404Threshold = Number(options.scan404Threshold || 8);
  const windowSeconds = Number(options.windowSeconds || 60);
  const customRules = typeof options.sigmaYaml === "string"
    ? parseSigmaLiteYaml(options.sigmaYaml)
    : loadDefaultSigmaRules();
  const activeWebRules = [...WEB_RULES, ...customRules];

  const lines = String(rawText || "")
    .replace(/\r\n/g, "\n")
    .split("\n");

  const alerts = [];
  const ipStats = new Map();
  let webEvents = 0;
  let sshEvents = 0;
  let parsedLines = 0;

  const touchIp = (ip) => {
    if (!ipStats.has(ip)) {
      ipStats.set(ip, {
        ip,
        requests: 0,
        http404: 0,
        http404Epochs: [],
        sshFailed: 0,
        sshFailEpochs: [],
        sshSuccess: 0,
        sshUsers: new Set(),
        alerts: 0,
        riskScore: 0,
      });
    }
    return ipStats.get(ip);
  };

  const addAlert = (a) => {
    alerts.push(a);
    const st = touchIp(a.ip);
    st.alerts += 1;
    const pts = { CRITICAL: 35, HIGH: 20, MEDIUM: 10, LOW: 5 }[a.severity] || 5;
    st.riskScore = Math.min(100, st.riskScore + pts);
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;

    // 1. Web Access Log
    const wm = line.match(ACCESS_RE);
    if (wm) {
      parsedLines++;
      webEvents++;
      const [, ip, ts, method, rawUri, statusStr, , , ua = ""] = wm;
      const status = Number(statusStr);
      const uri = safeDecode(rawUri);
      const st = touchIp(ip);
      st.requests += 1;
      if (status === 404 || status === 403) {
        st.http404 += 1;
        st.http404Epochs.push(parseLogEpochSec(ts));
      }

      const haystack = `${uri} ${ua}`;
      for (const rule of activeWebRules) {
        if (rule.regex.test(haystack)) {
          addAlert({
            id: rule.id,
            mitre: rule.mitre,
            tactic: rule.tactic,
            severity: rule.severity,
            title: rule.title,
            ip,
            timestamp: ts,
            lineNo: i + 1,
            evidence: `${method} ${rawUri} [HTTP ${status}]${ua ? ` | UA: ${ua}` : ""}`,
            recommendation: rule.recommendation,
          });
        }
      }
      continue;
    }

    // 2. SSH Failed Login
    const sf = line.match(SSH_FAIL_RE);
    if (sf) {
      parsedLines++;
      sshEvents++;
      const [, ts, user, ip] = sf;
      const st = touchIp(ip);
      st.sshFailed += 1;
      st.sshFailEpochs.push(parseLogEpochSec(ts));
      st.sshUsers.add(user);
      st.lastTs = ts;
      continue;
    }

    // 3. SSH Accepted Login
    const so = line.match(SSH_OK_RE);
    if (so) {
      parsedLines++;
      sshEvents++;
      const [, ts, user, ip] = so;
      const st = touchIp(ip);
      st.sshSuccess += 1;
      const okEpoch = parseLogEpochSec(ts);
      const recentFails = okEpoch !== null
        ? st.sshFailEpochs.filter((e) => e !== null && okEpoch - e >= 0 && okEpoch - e <= windowSeconds * 5).length
        : st.sshFailed;
      const peakBurst = maxBurstInWindow(st.sshFailEpochs, windowSeconds);
      if (recentFails >= bruteThreshold || peakBurst >= bruteThreshold) {
        addAlert({
          id: "SSH-COMPROMISE",
          mitre: "T1110.001",
          severity: "CRITICAL",
          title: `SSH Compromise Suspected After Brute-Force (user: ${user})`,
          ip,
          timestamp: ts,
          lineNo: i + 1,
          evidence: `Đăng nhập SSH thành công tài khoản '${user}' ngay sau chuỗi brute-force (${st.sshFailed} lần sai, burst ${peakBurst}/${windowSeconds}s) từ ${ip}.`,
          recommendation: "KHẨN CẤP: Cô lập máy chủ, thu hồi phiên SSH, đổi mật khẩu/SSH key và kiểm tra tiến trình/persistence.",
        });
      }
      continue;
    }
  }

  // Sliding Time-Window Correlation rules
  for (const st of ipStats.values()) {
    const sshBurst = maxBurstInWindow(st.sshFailEpochs, windowSeconds);
    if (sshBurst >= bruteThreshold) {
      addAlert({
        id: "SSH-BRUTE",
        mitre: "T1110.001",
        severity: "HIGH",
        title: `SSH Brute-Force Attack (${sshBurst} fails within ${windowSeconds}s)`,
        ip: st.ip,
        timestamp: st.lastTs || "N/A",
        lineNo: 0,
        evidence: `Đỉnh ${sshBurst} lần đăng nhập SSH thất bại trong cửa sổ ${windowSeconds}s (tổng ${st.sshFailed}, tài khoản: ${Array.from(st.sshUsers).slice(0, 6).join(", ")}).`,
        recommendation: "Cấu hình Fail2Ban, tắt đăng nhập bằng mật khẩu (PasswordAuthentication no), chỉ dùng SSH Key và giới hạn IP quản trị.",
      });
    }
    const fuzzBurst = maxBurstInWindow(st.http404Epochs, windowSeconds);
    if (fuzzBurst >= scan404Threshold) {
      addAlert({
        id: "WEB-FUZZ",
        mitre: "T1595.003",
        severity: "MEDIUM",
        title: `Directory Fuzzing Burst (${fuzzBurst} HTTP 403/404 within ${windowSeconds}s)`,
        ip: st.ip,
        timestamp: "Sliding-Window",
        lineNo: 0,
        evidence: `IP ${st.ip} tạo ra ${fuzzBurst} phản hồi 403/404 trong cửa sổ ${windowSeconds}s (tổng ${st.http404}/${st.requests} req).`,
        recommendation: "Bật Rate Limiting theo IP, ẩn phiên bản máy chủ (server_tokens off) và đưa IP vào danh sách giám sát.",
      });
    }
  }

  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  alerts.sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9));

  const TACTIC_MAP = {
    "WEB-SQLI": "Initial Access",
    "WEB-CMDI": "Execution",
    "WEB-LFI": "Discovery",
    "WEB-XSS": "Initial Access",
    "WEB-SENSITIVE": "Persistence",
    "WEB-SCANNER": "Reconnaissance",
    "WEB-FUZZ": "Reconnaissance",
    "SSH-BRUTE": "Credential Access",
    "SSH-COMPROMISE": "Credential Access",
  };

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const byRule = {};
  const byTactic = {};
  for (const a of alerts) {
    a.tactic = a.tactic || TACTIC_MAP[a.id] || "Other";
    counts[a.severity] = (counts[a.severity] || 0) + 1;
    byRule[a.id] = (byRule[a.id] || 0) + 1;
    byTactic[a.tactic] = (byTactic[a.tactic] || 0) + 1;
  }

  const topIps = Array.from(ipStats.values())
    .map(({ http404Epochs, sshFailEpochs, ...s }) => ({ ...s, sshUsers: Array.from(s.sshUsers) }))
    .sort((a, b) => b.riskScore - a.riskScore || b.alerts - a.alerts)
    .slice(0, 15);

  const report = {
    meta: {
      totalLines: lines.length,
      parsedLines,
      webEvents,
      sshEvents,
      uniqueIps: ipStats.size,
      bruteThreshold,
      scan404Threshold,
      windowSeconds,
      sigmaRulesLoaded: customRules.length,
      analyzedAt: new Date().toISOString(),
    },
    counts,
    byRule,
    byTactic,
    topIps,
    alerts,
  };
  report.defenseRules = generateDefenseRules(report);
  return report;
}

function generateDefenseRules(report, minRisk = 40) {
  const malicious = (report.topIps || []).filter((x) => x.riskScore >= minRisk);
  if (!malicious.length) {
    return {
      blockedIps: [],
      iptables: "# No IPs exceeded risk threshold (" + minRisk + ")",
      ufw: "# No IPs exceeded risk threshold (" + minRisk + ")",
      nginx: "# No IPs exceeded risk threshold (" + minRisk + ")",
    };
  }
  const ips = malicious.map((x) => x.ip);
  return {
    blockedIps: ips,
    iptables: ips.map((ip) => `sudo ${ip.includes(":") ? "ip6tables" : "iptables"} -I INPUT -s ${ip} -j DROP`).join("\n"),
    ufw: ips.map((ip) => `sudo ufw insert 1 deny from ${ip} to any`).join("\n"),
    nginx: ips.map((ip) => `deny ${ip};`).join("\n"),
  };
}

function renderIncidentHtml(report) {
  const esc = (s) => String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = report.alerts
    .map(
      (a) => `<tr><td><strong>${esc(a.id)}</strong><br><small>${esc(a.mitre)}</small></td>
      <td><strong>${esc(a.severity)}</strong></td><td>${esc(a.ip)}</td>
      <td><strong>${esc(a.title)}</strong><br><code style="font-size:11px">${esc(a.evidence)}</code></td>
      <td>${esc(a.recommendation)}</td></tr>`
    )
    .join("");
  return `<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><title>SentinelLog Incident Report</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:1150px;margin:24px auto;padding:0 16px;color:#0f172a}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:14px}th,td{border:1px solid #cbd5e1;padding:8px;vertical-align:top;text-align:left}th{background:#0f172a;color:#fff}</style></head><body>
<h1>SentinelLog — Báo Cáo Phân Tích Sự Cố An Ninh (SOC Incident Report)</h1>
<p>Thời điểm phân tích: ${esc(report.meta.analyzedAt)} | Tổng dòng log: ${report.meta.parsedLines} (Web: ${report.meta.webEvents}, SSH: ${report.meta.sshEvents}) | Tổng cảnh báo: <strong>${report.alerts.length}</strong> (Critical: ${report.counts.CRITICAL}, High: ${report.counts.HIGH}, Medium: ${report.counts.MEDIUM})</p>
<table><thead><tr><th>Rule / MITRE</th><th>Mức độ</th><th>IP Nguồn</th><th>Cảnh báo &amp; Bằng chứng</th><th>Khuyến nghị xử lý</th></tr></thead><tbody>${rows}</tbody></table>
</body></html>`;
}

function renderMitreNavigatorLayer(report) {
  const techMap = new Map();
  const sevRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  for (const a of report.alerts || []) {
    const id = String(a.mitre || "").split("/")[0].trim();
    if (!/^T\d{4}/.test(id)) continue;
    const prev = techMap.get(id) || { count: 0, maxSev: "LOW", rules: new Set() };
    prev.count += 1;
    prev.rules.add(a.id);
    if ((sevRank[a.severity] || 0) > (sevRank[prev.maxSev] || 0)) prev.maxSev = a.severity;
    techMap.set(id, prev);
  }
  const colorMap = { CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#38bdf8" };
  return {
    name: "SentinelLog Threat Detections",
    versions: { attack: "14", navigator: "4.9.1", layer: "4.5" },
    domain: "enterprise-attack",
    description: `Generated by SentinelLog at ${report.meta?.analyzedAt || new Date().toISOString()}`,
    techniques: Array.from(techMap.entries()).map(([techniqueID, info]) => ({
      techniqueID,
      score: info.count,
      color: colorMap[info.maxSev] || "#f97316",
      comment: `Hits: ${info.count} (${Array.from(info.rules).join(", ")})`,
      enabled: true,
    })),
  };
}

module.exports = { analyzeLogs, renderIncidentHtml, generateDefenseRules, parseSigmaLiteYaml, renderMitreNavigatorLayer };
