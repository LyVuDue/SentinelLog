# SentinelLog — Mini-SIEM & Log Threat Detection Engine

[![CI](https://github.com/LyVuDue/SentinelLog/actions/workflows/ci.yml/badge.svg)](https://github.com/LyVuDue/SentinelLog/actions/workflows/ci.yml)

Công cụ phân tích nhật ký an ninh mạng đa nguồn (Nginx/Apache Combined Access Log + Linux OpenSSH `auth.log` BSD/ISO-8601), hỗ trợ **luật chuẩn YAML kiểu Sigma**, tương quan **cửa sổ trượt thời gian (Sliding Time-Window)**, xuất **MITRE ATT&CK Navigator v4.5 Layer** và tự động sinh luật chặn Firewall.

![SentinelLog Architecture](docs/architecture.drawio.png)

## Tính năng chính
- **Sliding Time-Window Correlation (`60s` mặc định):** Phát hiện chính xác đỉnh bùng nổ SSH Brute-Force và HTTP 403/404 Fuzzing trong cửa sổ giây thực tế, triệt tiêu báo động giả đối với các lỗi đăng nhập rải rác dài ngày.
- **Bộ nạp luật kiểu Sigma (`rules/sigma-custom.yml`):** Cho phép mở rộng luật phát hiện bằng YAML ngay trên giao diện mà không cần sửa mã nguồn (tích hợp sẵn **Log4Shell JNDI `T1190`** và **Cloud Metadata SSRF `T1552.005`** cùng 9 luật cốt lõi).
- **MITRE ATT&CK Navigator v4.5 Export (`--navigator`):** Xuất tệp JSON nạp trực tiếp lên MITRE ATT&CK Navigator để trực quan hóa bản đồ kỹ thuật tấn công.
- **SOAR-lite Response:** Tự động sinh lệnh chặn IP nguy hiểm (`riskScore >= 40`) cho `iptables`, `ufw` và `nginx deny`.

## Cách chạy
- **Web UI:** Nhấp đúp `Mo_SentinelLog.cmd` (hoặc `node server.js --open` tại `http://127.0.0.1:4102`).
- **CLI:**
  ```bash
  node cli.js samples/demo-attack.log --window 60 --navigator mitre-layer.json
  node cli.js samples/demo-attack.log --html incident-report.html
  ```
- **Kiểm thử tự động:** `node --test`
