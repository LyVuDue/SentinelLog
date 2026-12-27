"use strict";

/**
 * SentinelLog — Mini-SIEM & Log Threat Detection Engine
 * Parses Nginx/Apache Combined Access Logs & Linux SSH auth.log
 * Maps detections to MITRE ATT&CK techniques
 */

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

const ACCESS_RE = /^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+([^"]+?)\s+\S+"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?/;
const SSH_TS = String.raw`(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))`;
const SSH_FAIL_RE = new RegExp(`^(${SSH_TS})\\s+\\S+\\s+sshd\\[\\d+\\]:\\s+Failed\\s+(?:password|publickey)\\s+for\\s+(?:invalid\\s+user\\s+)?(\\S+)\\s+from\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})`, "i");
const SSH_OK_RE = new RegExp(`^(${SSH_TS})\\s+\\S+\\s+sshd\\[\\d+\\]:\\s+Accepted\\s+(?:password|publickey)\\s+for\\s+(\\S+)\\s+from\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})`, "i");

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
        sshFailed: 0,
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
      if (status === 404 || status === 403) st.http404 += 1;

      const haystack = `${uri} ${ua}`;
      for (const rule of WEB_RULES) {
        if (rule.regex.test(haystack)) {
          addAlert({
            id: rule.id,
            mitre: rule.mitre,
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
      if (st.sshFailed >= bruteThreshold) {
        addAlert({
          id: "SSH-COMPROMISE",
          mitre: "T1110.001",
          severity: "CRITICAL",
          title: `SSH Compromise Suspected After Brute-Force (user: ${user})`,
          ip,
          timestamp: ts,
          lineNo: i + 1,
          evidence: `Đăng nhập SSH thành công tài khoản '${user}' sau ${st.sshFailed} lần thử sai liên tiếp từ ${ip}.`,
          recommendation: "KHẨN CẤP: Cô lập máy chủ, thu hồi phiên SSH, đổi mật khẩu/SSH key và kiểm tra tiến trình/persistence.",
        });
      }
      continue;
    }
  }

  // Correlation rules (Stateful aggregation across log)
  for (const st of ipStats.values()) {
    if (st.sshFailed >= bruteThreshold) {
      addAlert({
        id: "SSH-BRUTE",
        mitre: "T1110.001",
        severity: "HIGH",
        title: `SSH Brute-Force Attack (${st.sshFailed} failed logins)`,
        ip: st.ip,
        timestamp: st.lastTs || "N/A",
        lineNo: 0,
        evidence: `${st.sshFailed} lần đăng nhập SSH thất bại (tài khoản thử: ${Array.from(st.sshUsers).slice(0, 6).join(", ")}).`,
        recommendation: "Cấu hình Fail2Ban, tắt đăng nhập bằng mật khẩu (PasswordAuthentication no), chỉ dùng SSH Key và giới hạn IP quản trị.",
      });
    }
    if (st.http404 >= scan404Threshold) {
      addAlert({
        id: "WEB-FUZZ",
        mitre: "T1595.003",
        severity: "MEDIUM",
        title: `Directory Fuzzing / Enumeration Burst (${st.http404} HTTP 403/404)`,
        ip: st.ip,
        timestamp: "Aggregated",
        lineNo: 0,
        evidence: `IP ${st.ip} tạo ra ${st.http404} phản hồi 403/404 trên tổng ${st.requests} yêu cầu.`,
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
    a.tactic = TACTIC_MAP[a.id] || "Other";
    counts[a.severity] = (counts[a.severity] || 0) + 1;
    byRule[a.id] = (byRule[a.id] || 0) + 1;
    byTactic[a.tactic] = (byTactic[a.tactic] || 0) + 1;
  }

  const topIps = Array.from(ipStats.values())
    .map((s) => ({ ...s, sshUsers: Array.from(s.sshUsers) }))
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
    iptables: ips.map((ip) => `sudo iptables -I INPUT -s ${ip} -j DROP`).join("\n"),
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

module.exports = { analyzeLogs, renderIncidentHtml, generateDefenseRules };
