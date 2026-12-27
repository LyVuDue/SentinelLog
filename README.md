# SentinelLog — Mini-SIEM & Log Threat Detection Engine

Công cụ phân tích nhật ký an ninh mạng (Web Server Nginx/Apache + Linux OpenSSH `auth.log`), phát hiện tự động các hành vi tấn công phổ biến và ánh xạ theo khung **MITRE ATT&CK**.

## Tính năng chính
- **Phân tích đa nguồn:** Hỗ trợ Combined Access Log (Nginx/Apache) và Syslog OpenSSH (`auth.log`) trong cùng một phiên.
- **9 luật phát hiện (Stateless & Stateful Correlation):**
  - `WEB-SQLI` (`T1190`): SQL Injection
  - `WEB-CMDI` (`T1059`): OS Command Injection
  - `WEB-LFI` (`T1083`): Path Traversal / Local File Inclusion
  - `WEB-XSS` (`T1189`): Cross-Site Scripting
  - `WEB-SENSITIVE` (`T1505.003`): Dò tìm `.env`, `.git`, webshell
  - `WEB-SCANNER` (`T1595.002`): Nhận diện công cụ quét tự động (`sqlmap`, `nikto`, `gobuster`, `nuclei`...)
  - `WEB-FUZZ` (`T1595.003`): Phát hiện bùng nổ 403/404 (Directory Enumeration)
  - `SSH-BRUTE` (`T1110.001`): Phát hiện vét cạn mật khẩu SSH theo ngưỡng IP
  - `SSH-COMPROMISE` (`T1110.001`): Cảnh báo khẩn cấp khi đăng nhập SSH thành công ngay sau chuỗi brute-force
- **Chấm điểm rủi ro theo IP (0–100)** & **Xuất báo cáo SOC** định dạng HTML, JSON, CSV.
- **Zero-dependency:** Chạy trực tiếp trên Node.js 18+, không cần cài đặt thư viện ngoài.

## Cách chạy
- **Giao diện Web SOC:** Nhấp đúp `Mo_SentinelLog.cmd` hoặc chạy `node server.js` rồi truy cập `http://127.0.0.1:4102`.
- **Dòng lệnh (CLI):**
  ```bash
  node cli.js samples/demo-attack.log
  node cli.js samples/demo-attack.log --html incident-report.html
  node cli.js samples/demo-attack.log --json
  ```
- **Chạy kiểm thử tự động:** `node --test`
