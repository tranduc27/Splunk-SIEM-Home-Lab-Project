Triển khai hệ thống SIEM Lab sử dụng Splunk Enterprise 10.2.3 trên Ubuntu Server nhằm giám sát và phát hiện các cuộc tấn công Brute Force vào máy ảo Windows Server thông qua RDP.

---

## Project Overview

Dự án này triển khai một hệ thống SIEM tập trung sử dụng Splunk Enterprise 10.2.3 trong môi trường Lab ảo hóa. Mục tiêu chính là thu thập, phân tích Windows Security Event Logs từ máy ảo Windows Server 2022 và tự động phát hiện các cuộc tấn công Brute Force thông qua RDP.

Hệ thống sử dụng Splunk Universal Forwarder để gửi log từ Windows endpoint về Splunk Server. Detection rule được xây dựng bằng SPL để phát hiện nhiều sự kiện đăng nhập thất bại `EventCode=4625` trong một khoảng thời gian ngắn.

---

## Architecture

**SIEM Server:** Ubuntu Server - Splunk Enterprise 10.2.3 - IP: `192.168.122.69`

**Endpoint:** Windows Server 2022 VM - Splunk Universal Forwarder - IP: `192.168.122.114`

**Attacker:** Kali Linux - Hydra - IP: `192.168.122.50`

**Log Forwarding:** Windows logs được gửi về Splunk thông qua TCP port `9997`.

**Detection Source:** Windows Security Event Log - `EventCode=4625`

---

## Implementation Phases

### Phase 1-2: Splunk Setup & Forwarding Configuration

Triển khai Splunk Enterprise 10.2.3 trên Ubuntu Server.

Tạo index riêng để lưu Windows Event Logs:

```text
wineventlog
```

Bật receiving port để nhận log từ Windows Universal Forwarder:

```text
TCP 9997
```

Cấu hình Windows Universal Forwarder gửi log về Splunk Server:

```ini
[tcpout]
defaultGroup = default-autolb-group

[tcpout:default-autolb-group]
server = 192.168.122.69:9997

[tcpout-server://192.168.122.69:9997]
```

Kết quả: Universal Forwarder kết nối thành công tới Splunk Server.

```text
Active forwards:
    192.168.122.69:9997
```

---

### Phase 3-4: Log Collection & Detection

Cấu hình Splunk Universal Forwarder để thu thập Windows Security, System và Application logs.

```ini
[WinEventLog://Security]
disabled = 0
index = wineventlog
sourcetype = WinEventLog:Security

[WinEventLog://System]
disabled = 0
index = wineventlog
sourcetype = WinEventLog:System

[WinEventLog://Application]
disabled = 0
index = wineventlog
sourcetype = WinEventLog:Application
```

Log chính dùng cho detection:

```text
EventCode=4625 - Failed Logon
```

Thiết lập Detection Rule bằng SPL: cảnh báo nếu một user có hơn 5 lần đăng nhập sai trong vòng 2 phút.

```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| eval target_user=coalesce(TargetUserName, Account_Name)
| eval src_ip=coalesce(Source_Network_Address, IpAddress, src)
| where isnotnull(target_user)
| bin _time span=2m
| stats count as failed_attempts min(_time) as first_seen max(_time) as last_seen values(Failure_Reason) as failure_reason values(Logon_Type) as logon_type by _time, target_user, src_ip, host
| where failed_attempts > 5
| convert ctime(first_seen) ctime(last_seen)
| sort - failed_attempts
```

Alert configuration:

```text
Alert Type: Scheduled
Schedule: Every 2 minutes
Trigger Condition: Number of Results > 0
Severity: High
Trigger Action: Add to Triggered Alerts
```

---

### Phase 5: Attack Simulation - The Real Test

Sử dụng Hydra trên Kali Linux để mô phỏng brute-force RDP vào Windows Server 2022.

User test trên Windows:

```powershell
net user TranDuc password123 /add
net localgroup "Remote Desktop Users" TranDuc /add
```

Command mô phỏng brute-force từ Kali:

```bash
hydra -l TranDuc -P pass.txt rdp://192.168.122.114 -t 1 -w 5 -V
```

Kết quả: Splunk ghi nhận thành công 6 lần đăng nhập sai và kích hoạt alert brute-force.

---

## Detection Result

| Field | Value |
|---|---|
| SIEM Server | Splunk Enterprise 10.2.3 |
| Target Host | WIN-NNQ7S25HEMH |
| Target IP | 192.168.122.114 |
| Attacker IP | 192.168.122.50 |
| Target User | TranDuc |
| EventCode | 4625 |
| Failed Attempts | 6 |
| Time Window | 2 minutes |
| Logon Type | 3 |
| Severity | High |
| Alert Status | Triggered |

---

## Technical Challenges & Troubleshooting

### Lỗi thiếu dung lượng khi cài Splunk

**Vấn đề:** Quá trình cài đặt Splunk báo lỗi `No space left on device`.

**Phân tích:** Ubuntu VM ban đầu chỉ có 25GB disk, không đủ để cài Splunk Enterprise.

**Giải quyết:** Tăng disk từ 25GB lên 60GB bằng `qemu-img resize`, sau đó mở rộng partition bằng `growpart` và `resize2fs`.

---

### Lỗi Splunk không nên chạy trực tiếp bằng root

**Vấn đề:** Splunk cảnh báo việc chạy bằng root đã bị deprecated.

**Giải quyết:** Tạo user riêng `splunk`, cấp quyền thư mục `/opt/splunk` và chạy Splunk bằng non-root user.

---

### Universal Forwarder trỏ nhầm IP

**Vấn đề:** Forwarder ban đầu gửi log về `192.168.122.1:9997`, đây là gateway chứ không phải Splunk Server.

**Giải quyết:** Chỉnh file `outputs.conf` để forwarder gửi log về đúng IP Splunk Server:

```text
192.168.122.69:9997
```

---

### EventCode 4625 chưa xuất hiện ban đầu

**Vấn đề:** Query `EventCode=4625` ban đầu không có kết quả.

**Phân tích:** Windows Security Logs đã được ingest, nhưng chưa có failed logon event mới.

**Giải quyết:** Tạo failed logon thủ công và sau đó mô phỏng brute-force bằng Hydra.

---

## Evidence & Results

### Windows Security EventCode 4625

<img width="1283" height="803" alt="image" src="https://github.com/user-attachments/assets/fc7fbadf-3666-4140-9607-2aa11bb09a2b" />


Splunk thu thập thành công Windows Security Event Logs với `EventCode=4625`.

---

### Brute Force Detection Query Result

<img width="1275" height="803" alt="image" src="https://github.com/user-attachments/assets/009cf9f8-f09f-4f1d-8350-94d7e5db9d4c" />


Detection query phát hiện 6 lần đăng nhập thất bại từ Kali Linux tới tài khoản `TranDuc`.

---

### Alert Rule Created

<img width="1220" height="773" alt="image" src="https://github.com/user-attachments/assets/41c2523e-4221-4162-9289-be40820d5671" />

Scheduled alert được tạo với điều kiện `Number of Results > 0` và severity `High`.

---

### Triggered Alerts

<img width="1277" height="803" alt="image" src="https://github.com/user-attachments/assets/276dbb17-0064-4d64-98f3-230130242c81" />


Alert đã được kích hoạt thành công sau khi mô phỏng brute-force bằng Hydra.

---

### Brute Force Attack Simulation - Kali Linux

<img width="1278" height="345" alt="image" src="https://github.com/user-attachments/assets/0d58fbfb-efcf-4ae9-a83e-c3ebb2fde635" />


Kali Linux sử dụng Hydra để mô phỏng tấn công brute-force RDP trong môi trường lab.

---

## Key Findings & Lessons Learned

**Centralized Log Collection:** Splunk Universal Forwarder có thể thu thập Windows Security Logs và gửi về Splunk Enterprise để phân tích tập trung.

**Detection Engineering:** Windows EventCode `4625` là nguồn log quan trọng để phát hiện failed logon và brute-force attack.

**Incident Response:** Alert cung cấp đầy đủ thông tin như IP nguồn, tài khoản bị tấn công, host bị ảnh hưởng và số lần đăng nhập thất bại.

**False Positive Reduction:** Việc nhóm theo `target_user`, `src_ip` và `host` giúp alert rõ ngữ cảnh hơn và giảm nhiễu.

**Troubleshooting:** Quá trình triển khai giúp rèn luyện kỹ năng xử lý lỗi thực tế như thiếu dung lượng disk, sai cấu hình forwarder, lỗi port và kiểm tra log ingestion.

