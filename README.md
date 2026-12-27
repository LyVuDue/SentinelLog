# SentinelLog — Mini-SIEM & Log Threat Detection Engine

Công cụ phân tích nhật ký an ninh mạng đa nguồn (Nginx/Apache Combined Access Log + Linux OpenSSH `auth.log`, bao gồm định dạng ISO-8601 trên Ubuntu 24.04), ánh xạ **MITRE ATT&CK** và tự động sinh luật chặn Firewall.

## Tính năng chính
- **9 luật phát hiện (Stateless & Stateful Correlation):**
  - `WEB-SQLI` (`T1190`), `WEB-CMDI` (`T1059`), `WEB-LFI` (`T1083`, hỗ trợ giải mã URL nhiều lớp), `WEB-XSS` (`T1189`), `WEB-SENSITIVE` (`T1505.003`), `WEB-SCANNER` (`T1595.002`), `WEB-FUZZ` (`T1595.003`), `SSH-BRUTE` (`T1110.001`), `SSH-COMPROMISE` (`T1110.001`).
- **Ma trận MITRE ATT&CK Tactics & Điểm rủi ro IP (`0–100`):** Thống kê theo Tactic (*Reconnaissance, Initial Access, Execution, Discovery, Credential Access, Persistence*).
- **Tự động sinh luật phản ứng (SOAR-lite):** Xuất trực tiếp lệnh chặn các IP nguy hiểm cho `iptables`, `ufw` và `nginx deny`.
- **Xuất báo cáo an toàn:** HTML, JSON và CSV (có chống OWASP CSV Formula Injection).

## Cách chạy
- **Web UI:** Nhấp đúp `Mo_SentinelLog.cmd` (hoặc chạy `node server.js --open` tại `http://127.0.0.1:4102`).
- **CLI:**
  ```bash
  node cli.js samples/demo-attack.log --brute 5 --fuzz 8
  node cli.js samples/demo-attack.log --html incident-report.html
  node cli.js samples/demo-attack.log --json
  ```
- **Kiểm thử tự động:** `node --test`
