# Buổi 9 — Parasite

## 📋 Đề bài

### Parasite — Memory Forensics

Phân tích file memory dump `myimage.raw` (giải nén từ `myimage.zip`, ~975 MB) để trả lời 10 câu hỏi (0x01 → 0x0A).

**Công cụ:** Volatility 3 (hoặc công cụ phân tích memory khác)

> File evidence quá lớn để đưa lên GitHub. Ảnh chụp câu hỏi của từng câu nằm trong thư mục `../images/` (file `b9_qXX.jpg`).

### Câu hỏi

1. Thời điểm file memory dump được tạo là khi nào?
2. Computer name của máy được dump là gì?
3. Địa chỉ IP và port mà kẻ tấn công sử dụng để connect về máy của hắn là gì?
4. PID của tiến trình đáng ngờ là gì?
5. Tên của tiến trình đáng ngờ? (bao gồm cả extension)
6. Cung cấp CreateTime của tiến trình đáng ngờ?
7. PID tiến trình con của tiến trình đáng ngờ là gì?
8. Kẻ tấn công đã sử dụng kỹ thuật nào trong cuộc tấn công này. Cung cấp MITRE ATT&CK sub-technique ID?
9. Đường dẫn đầy đủ của tệp tin độc hại là gì (bao gồm cả C:\)?
10. SHA256 của tệp tin độc hại là gì?

---

## 🛠️ Writeup

> Người làm: tkienn · Nền tảng: DFIR Lab

### Kịch bản

Phân tích file memory dump `myimage.raw` (giải nén từ `myimage.zip`).

**Công cụ:** Volatility 3 (hoặc công cụ phân tích memory khác)

### Mục lục

- [Câu 1 — 0x01](#câu-1--0x01)
- [Câu 2 — 0x02](#câu-2--0x02)
- [Câu 3 — 0x03](#câu-3--0x03)
- [Câu 4 — 0x04](#câu-4--0x04)
- [Câu 5 — 0x05](#câu-5--0x05)
- [Câu 6 — 0x06](#câu-6--0x06)
- [Câu 7 — 0x07](#câu-7--0x07)
- [Câu 8 — 0x08](#câu-8--0x08)
- [Câu 9 — 0x09](#câu-9--0x09)
- [Câu 10 — 0x0A](#câu-10--0x0a)

---

### Câu 1 — 0x01

**Đề bài:** Thời điểm file memory dump được tạo là khi nào?

**Định dạng đáp án:** `YYYY-MM-DD HH:MM:SS`

![Đề bài câu 1](images/b9_q01.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `myimage.raw` (memory dump)
- Công cụ: Volatility 3 (2.28.2): `vol -f myimage.raw windows.info`

#### Cách làm

1. Chạy `windows.info`. Trường `SystemTime` là thời gian hệ thống tại thời điểm chụp RAM.
2. Đối chiếu `windows.pslist`: tiến trình `winpmem_mini_x64` (công cụ dump RAM) được tạo đúng lúc 11:29:59.

![Cách làm câu 1 (1)](images/b9_q01_solve1.png)

#### Flag

- **Flag:** `2026-10-30 11:29:59`
- **Flag lấy từ đâu:** Trường `SystemTime` trong output `windows.info` (đọc từ KUSER_SHARED_DATA).

---

### Câu 2 — 0x02

**Đề bài:** Computer name của máy được dump là gì?

![Đề bài câu 2](images/b9_q02.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Biến môi trường của tiến trình trong RAM
- Công cụ: `vol -f myimage.raw windows.envars --pid 648` (hoặc `windows.registry.printkey` key `ComputerName`)

#### Cách làm

1. Chạy `windows.envars` cho một tiến trình hệ thống (ví dụ PID 648) và tìm biến `COMPUTERNAME`.

![Cách làm câu 2 (1)](images/b9_q02_solve1.png)

#### Flag

- **Flag:** `DESKTOP-S2PQN78`
- **Flag lấy từ đâu:** Biến `COMPUTERNAME` trong `windows.envars`.

---

### Câu 3 — 0x03

**Đề bài:** Địa chỉ IP và port mà kẻ tấn công sử dụng để connect về máy của hắn là gì?

**Định dạng đáp án:** `IP:Port`

![Đề bài câu 3](images/b9_q03.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Bảng kết nối mạng trong RAM
- Công cụ: `vol -f myimage.raw windows.netscan`

#### Cách làm

1. Chạy `windows.netscan`, tìm kết nối ra ngoài bất thường. Phần lớn là 443 (HTTPS) của OneDrive/Edge.
2. `OneDrive.exe` PID 5152 có kết nối tới **192.168.145.128:4446** (cổng không chuẩn, IP nội bộ), ESTABLISHED lúc 11:27:30, kèm một lần CLOSED lúc 11:27:08 (thử kết nối trước đó).

![Cách làm câu 3 (1)](images/b9_q03_solve1.png)

#### Flag

- **Flag:** `192.168.145.128:4446`
- **Flag lấy từ đâu:** Dòng `ForeignAddr/ForeignPort` của kết nối ESTABLISHED do OneDrive.exe (5152) mở, trong `windows.netscan`.

---

### Câu 4 — 0x04

**Đề bài:** PID của tiến trình đáng ngờ là gì?

![Đề bài câu 4](images/b9_q04.jpg)

#### Artifact / công cụ sử dụng

- Artifact: netscan + pstree
- Công cụ: `windows.netscan`, `windows.pstree`

#### Cách làm

1. Tiến trình sở hữu kết nối C2 ở Q3 là PID **5152**.
2. pstree: 5152 có con là `cmd.exe` (6736). Một tiến trình OneDrive bình thường không bao giờ sinh shell, nên đây là tiến trình đáng ngờ.

![Cách làm câu 4 (1)](images/b9_q04_solve1.png)

![Cách làm câu 4 (2)](images/b9_q03_solve1.png)

#### Flag

- **Flag:** `5152`
- **Flag lấy từ đâu:** Cột PID của kết nối tới 192.168.145.128:4446.

---

### Câu 5 — 0x05

**Đề bài:** Tên của tiến trình đáng ngờ? (bao gồm cả extension)

![Đề bài câu 5](images/b9_q05.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Process list
- Công cụ: `windows.pstree`, `windows.cmdline`

#### Cách làm

1. PID 5152 = `OneDrive.exe`, parent là `svchost.exe -k netsvcs` (456, Task Scheduler), command line `"C:/Users/revil/AppData/Local/Microsoft/OneDrive\OneDrive.exe" /background`.
2. Bản thân OneDrive.exe là file thật của Microsoft, nhưng đã nạp DLL giả (Q8).

![Cách làm câu 5 (1)](images/b9_q04_solve1.png)

![Cách làm câu 5 (2)](images/b9_q04_solve2.png)

#### Flag

- **Flag:** `OneDrive.exe`
- **Flag lấy từ đâu:** Cột `ImageFileName` của PID 5152.

---

### Câu 6 — 0x06

**Đề bài:** Cung cấp CreateTime của tiến trình đáng ngờ?

**Định dạng đáp án:** `YYYY-MM-DD HH:MM:SS`

![Đề bài câu 6](images/b9_q06.jpg)

#### Artifact / công cụ sử dụng

- Artifact: EPROCESS.CreateTime
- Công cụ: `windows.pstree` / `windows.pslist`

#### Cách làm

1. Đọc cột `CreateTime` của PID 5152 trong pstree/pslist: `2026-10-30 11:24:49 UTC`.

![Cách làm câu 6 (1)](images/b9_q04_solve1.png)

#### Flag

- **Flag:** `2026-10-30 11:24:49`
- **Flag lấy từ đâu:** Cột `CreateTime` của OneDrive.exe (5152).

---

### Câu 7 — 0x07

**Đề bài:** PID tiến trình con của tiến trình đáng ngờ là gì?

![Đề bài câu 7](images/b9_q07.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Cây tiến trình
- Công cụ: `windows.pstree`

#### Cách làm

1. Trong pstree, dưới 5152 có `cmd.exe` **PID 6736** (PPID 5152) tạo lúc 11:27:30, trùng giây với kết nối :4446 ESTABLISHED, tức là reverse shell. cmd.exe này có `conhost.exe` 2264.

![Cách làm câu 7 (1)](images/b9_q04_solve1.png)

#### Flag

- **Flag:** `6736`
- **Flag lấy từ đâu:** Dòng `cmd.exe` có PPID = 5152 trong `windows.pstree`.

---

### Câu 8 — 0x08

**Đề bài:** Kẻ tấn công đã sử dụng kỹ thuật nào trong cuộc tấn công này. Cung cấp MITRE ATT&CK sub-technique ID?

**Định dạng đáp án:** `TXXXX.XXX`

![Đề bài câu 8](images/b9_q08.jpg)

#### Artifact / công cụ sử dụng

- Artifact: DLL list của PID 5152
- Artifact: VERSION.dll dump từ RAM
- Công cụ: `windows.dlllist --pid 5152`, `windows.dumpfiles`, `strings`

#### Cách làm

1. `dlllist`: OneDrive.exe nạp `C:\Users\revil\AppData\Local\Microsoft\OneDrive\VERSION.dll` (nằm cạnh exe) **và** `C:\Windows\System32\version.dll` bản thật. Do thứ tự tìm DLL, bản trong thư mục ứng dụng được nạp trước.
2. Strings của DLL dump: `HERMES-SIDELOAD-VERSIONDLL-MARKER`, `SIDELOADED into PID=%lu (%s) via proxy version.dll`, `C:\Windows\System32\version.dll` (forward export), `cmd.exe`, `192.168.145.128`, tức là **proxy DLL side-loading**.

![Cách làm câu 8 (1)](images/b9_q08_solve1.png)

![Cách làm câu 8 (2)](images/b9_q08_solve2.png)

#### Flag

- **Flag:** `T1574.002`
- **Flag lấy từ đâu:** Hijack Execution Flow: DLL Side-Loading. Ứng dụng hợp lệ (OneDrive.exe) nạp DLL độc hại đặt cùng thư mục.
- Ghi chú: từ ATT&CK v17 (04/2025), T1574.002 được gộp vào T1574.001 "DLL". Nếu hệ thống dùng phiên bản mới thì thử `T1574.001`.

---

### Câu 9 — 0x09

**Đề bài:** Đường dẫn đầy đủ của tệp tin độc hại là gì (bao gồm cả C:\)?

![Đề bài câu 9](images/b9_q09.jpg)

#### Artifact / công cụ sử dụng

- Artifact: FILE_OBJECT trong RAM
- Công cụ: `windows.dlllist --pid 5152`, `windows.filescan`

#### Cách làm

1. Đường dẫn DLL lấy từ `dlllist` (base 0x7ffcd1770000, size 0x41000).
2. `filescan` thấy FILE_OBJECT `0x8c822dd09d50` → `\Users\revil\AppData\Local\Microsoft\OneDrive\version.dll`.

![Cách làm câu 9 (1)](images/b9_q09_solve1.png)

![Cách làm câu 9 (2)](images/b9_q08_solve1.png)

#### Flag

- **Flag:** `C:\Users\revil\AppData\Local\Microsoft\OneDrive\VERSION.dll`
- **Flag lấy từ đâu:** Cột `Path` của VERSION.dll trong `windows.dlllist --pid 5152`.

---

### Câu 10 — 0x0A

**Đề bài:** SHA256 của tệp tin độc hại là gì?

![Đề bài câu 10](images/b9_q10.jpg)

#### Artifact / công cụ sử dụng

- Artifact: File VERSION.dll trong cache bộ nhớ
- Công cụ: `vol -f myimage.raw -o dump windows.dumpfiles --virtaddr 0x8c822dd09d50`, `sha256sum` / `Get-FileHash`

#### Cách làm

1. Dump file object của VERSION.dll (offset lấy từ filescan). DataSectionObject báo lỗi, còn ImageSectionObject dump được `file.0x8c822dd09d50.0x8c822bed6880.ImageSectionObject.version.dll.img` (47616 bytes).
2. Tính SHA256 của file dump.

![Cách làm câu 10 (1)](images/b9_q10_solve1.png)

#### Flag

- **Flag:** `d575546f42def34ca1a26c11da35f85b38da2364dc4678b40d09c6ce2c740944`
- **Flag lấy từ đâu:** SHA256 của ImageSectionObject dump ra từ RAM.
- ⚠️ Lưu ý: trang đầu (PE header) của DLL không còn resident trong RAM (file dump bắt đầu bằng byte 0), và DataSectionObject không dump được. Vì vậy hash trên có thể **khác** hash file gốc trên đĩa. Nếu hệ thống không chấp nhận, cần file gốc (ví dụ từ ổ đĩa/triage) để tính lại.

---

### Tổng kết

| Thời gian (UTC, 2026-10-30) | Sự kiện | Nguồn |
|---|---|---|
| trước đó | Attacker đặt proxy `VERSION.dll` vào `C:\Users\revil\AppData\Local\Microsoft\OneDrive\` | filescan, dlllist |
| 11:24:49 | Task Scheduler (svchost netsvcs 456) chạy `OneDrive.exe /background` (PID 5152) → nạp VERSION.dll giả (DLL side-loading, T1574.002) | pstree, dlllist |
| 11:27:08 | Thử kết nối tới 192.168.145.128:4446 (CLOSED) | netscan |
| 11:27:30 | Reverse shell: kết nối ESTABLISHED tới 192.168.145.128:4446, sinh `cmd.exe` 6736 (+ conhost 2264) | netscan, pstree |
| 11:29:59 | Dump RAM bằng winpmem trên `DESKTOP-S2PQN78` | windows.info |

**Bảng flag**

| Câu | Flag |
|---|---|
| 1 | `2026-10-30 11:29:59` |
| 2 | `DESKTOP-S2PQN78` |
| 3 | `192.168.145.128:4446` |
| 4 | `5152` |
| 5 | `OneDrive.exe` |
| 6 | `2026-10-30 11:24:49` |
| 7 | `6736` |
| 8 | `T1574.002` |
| 9 | `C:\Users\revil\AppData\Local\Microsoft\OneDrive\VERSION.dll` |
| 10 | `d575546f42def34ca1a26c11da35f85b38da2364dc4678b40d09c6ce2c740944` (hash bản dump từ RAM) |
