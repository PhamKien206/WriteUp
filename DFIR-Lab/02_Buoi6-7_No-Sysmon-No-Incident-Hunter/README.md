# Buổi 6&7 — No Sysmon, No Incident Hunter, No Problem

## 📋 Đề bài

### Kịch bản

Bạn là một nhân viên mới của bộ phận Điều tra số và ứng cứu sự cố. Hôm nay, bạn được giao nhiệm vụ điều tra máy của một nạn nhân thuộc công ty Kozyybear.
Nạn nhân nói đã nhận được một tin nhắn thông qua một web chat yêu cầu cài đặt một số công cụ thuộc bộ phận IT. Bộ phận IT của công ty đã xác nhận không có yêu cầu cài đặt nào và họ đã lỡ tiến hành xóa một số tệp tin và thư mục để đảm bảo an toàn mà không giữ nguyên tình trạng máy.
Hãy sử dụng những kiến thức đã học để phân tích và điều tra nguyên nhân, hành vi xung quanh cuộc tấn công.

Công cụ cần sử dụng: 
- MftECmd
- PECmd
- TimelineExplorer
- RegistryExplore/Registry Spy/WRR
- RegRipper3.0
- FTK Imager
- DB Browser

Lưu ý: Không sử dụng AI để tìm kiếm tự động đáp án trong quá trình làm bài. Mọi hành vi sử dụng sẽ được kiểm tra và xóa toàn bộ submit.

- Link challenge: https://drive.google.com/file/d/1zKCNambXE6zhPXE6rRaoB791XD7UW9jz/view?usp=sharing

### Câu hỏi

1. Địa chỉ IP của máy nạn nhân là gì?
2. Địa chỉ email mà người dùng đã sử dụng khi đăng nhập máy là gì?
3. Người dùng đã truy cập 1 trang web chat online. URL của web chat đó là gì?
4. Người dùng đã tải xuống 1 tệp tin nén từ cuộc trò chuyện. Tên của tệp tin nén đó là gì?
5. Thời gian nào tệp tin ở Q4 đã được tải xuống thành công? (UTC)
6. Người dùng đã giải nén tệp tin nén và thực thi một file trong đó. Đường dẫn đầy đủ của tệp thực thi đó là gì?
7. SHA1 của tệp tin ở Q6 là gì?
8. Tệp thực thi đã được chạy với quyền nào?
9. Tệp thực thi được chạy lần đầu vào thời gian nào?
10. Tổng số bytes dữ liệu mà tệp thực thi độc hại đã gửi ra ngoài mạng là bao?
11. Kẻ tấn công đã sử dụng một công cụ để xóa dữ liệu trong quá trình tấn công. Tên của công cụ đó là gì? (Không kèm extension)
12. Kẻ tấn công đã sử dụng một kỹ thuật khác để đánh lạc hướng các nhà điều tra về thời gian khởi chạy chính xác của tệp thực thi ở Q6. Thời gian đã bị sửa thành ngày bao nhiêu?
13. Kẻ tấn công đã tải xuống 2 tệp tin nén khác trong quá trình tấn công. Phân tích theo timestamp, tên của hai tệp tin lần lượt là gì?
14. Do kỹ thuật ở Q12 không thể thực hiện khi tiến trình đang chạy, kẻ tấn công đã sử dụng một script khác chạy sau một khoảng thời gian cố định để thực hiện kỹ thuật đó. Tên của tệp script đó là gì?
15. Kẻ tấn công đã sử dụng 2 tệp thực thi khác từ 1 tệp tin nén ở Q13. Tìm và tính hash MD5 từ 3 yếu tố: tên của tệp thực thi được chạy cuối cùng, PID và Parent PID của nó?

---

## 🛠️ Writeup

> Người làm: tkienn · Nền tảng: DFIR Lab

### Kịch bản

Máy Windows của nạn nhân thuộc công ty Kozyybear, nhận tin nhắn qua web chat yêu cầu cài công cụ IT giả mạo. Evidence: bản KAPE triage `2026-10-05T110649_202605-10-Case102.zip` (đề trong DESC-2.md).

**Công cụ:** MFTECmd, PECmd, TimelineExplorer, Registry Explorer / RegRipper, FTK Imager, DB Browser for SQLite, SrumECmd, AmcacheParser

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
- [Câu 11 — 0x0B](#câu-11--0x0b)
- [Câu 12 — 0x0C](#câu-12--0x0c)
- [Câu 13 — 0x0D](#câu-13--0x0d)
- [Câu 14 — 0x0E](#câu-14--0x0e)
- [Câu 15 — 0x0F](#câu-15--0x0f)

---

### Câu 1 — 0x01

**Đề bài:** Địa chỉ IP của máy nạn nhân là gì?

![Đề bài câu 1](images/b67_q01.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `C\Windows\System32\config\SYSTEM` → `ControlSet001\Services\Tcpip\Parameters\Interfaces\{107c43db-19e3-4b4a-958b-ca4929ad600e}`
- Công cụ: Registry Explorer (mở hive SYSTEM offline); ảnh minh họa dùng script `reg.py` (thư viện regipy) cho cùng key

#### Cách làm

1. Giải nén bản KAPE triage, mở hive `SYSTEM` bằng Registry Explorer (khi hỏi replay transaction log thì chọn Yes để hive sạch).
2. Kiểm tra `Select\Current` = 1 → ControlSet đang dùng là `ControlSet001`.
3. Đi tới `ControlSet001\Services\Tcpip\Parameters\Interfaces`. Mỗi subkey GUID là một card mạng; card có `EnableDHCP=1` và giá trị `DhcpIPAddress` (LastWrite 2026-10-05) là card đang dùng.
4. (Phụ) `ControlSet001\Control\ComputerName\ComputerName` → tên máy `DESKTOP-5NMPEFL`.

![Cách làm câu 1 (1)](images/b67_q01_solve1.png)

#### Flag

- **Flag:** `192.168.220.131`
- **Flag lấy từ đâu:** Giá trị `DhcpIPAddress` trong subkey interface `{107c43db-…}`. Đây là IP mà DHCP cấp cho card mạng duy nhất đang hoạt động trên máy nạn nhân lúc xảy ra sự cố.

---

### Câu 2 — 0x02

**Đề bài:** Địa chỉ email mà người dùng đã sử dụng khi đăng nhập máy là gì?

![Đề bài câu 2](images/b67_q02.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `C\Windows\System32\config\SAM` → `SAM\Domains\Account\Users\000003E9` (RID 1001 = user `revil`)
- Công cụ: Registry Explorer / RegRipper (plugin `samparse`); ảnh dùng `reg.py` (regipy)

#### Cách làm

1. Mở hive `SAM`, vào `SAM\Domains\Account\Users\Names` → user `revil` có RID 0x3E9.
2. Mở key `Users\000003E9`. Tài khoản đăng nhập bằng Microsoft Account có thêm các giá trị `InternetUserName`, `InternetProviderGUID`, `GivenName`, `Surname`.
3. Giá trị `InternetUserName` ở dạng REG_BINARY UTF‑16LE → decode ra địa chỉ email (RegRipper `samparse` cũng in dòng `Internet Name`).

![Cách làm câu 2 (1)](images/b67_q02_solve1.png)

#### Flag

- **Flag:** `revilsyndromex09@proton.me`
- **Flag lấy từ đâu:** `SAM\…\Users\000003E9\InternetUserName`. Đây là email của Microsoft Account mà user `revil` dùng để đăng nhập Windows.

---

### Câu 3 — 0x03

**Đề bài:** Người dùng đã truy cập 1 trang web chat online. URL của web chat đó là gì?

**Định dạng đáp án:** `http://xxxxxxx.xxxxxx/`

![Đề bài câu 3](images/b67_q03.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `C\Users\revil\AppData\Local\Microsoft\Edge\User Data\Default\History` (SQLite), bảng `urls`
- Công cụ: DB Browser for SQLite; ảnh dùng script `edge.py` (sqlite3) để chuyển `last_visit_time` (WebKit time) sang UTC

#### Cách làm

1. Copy file `History` của Edge ra ngoài và mở bằng DB Browser for SQLite.
2. Chạy truy vấn `SELECT url,title,datetime(last_visit_time/1000000-11644473600,'unixepoch') FROM urls ORDER BY last_visit_time;`.
3. Ngày 2026-10-05, lúc 09:41:17 user mở `http://libera.chat/`, rồi lúc 09:42:15 vào client web chat `https://web.libera.chat/` (Libera.Chat IRC). Ngay sau đó là các link Google Drive được gửi qua chat.

![Cách làm câu 3 (1)](images/b67_q03_solve1.png)

#### Flag

- **Flag:** `http://web.libera.chat/`
- **Flag lấy từ đâu:** Bảng `urls` trong Edge History: bản ghi `web.libera.chat` (title "Libera.Chat"), là trang web chat duy nhất user truy cập ngay trước khi tải file độc hại.
- Ghi chú: định dạng đề `http://xxxxxxx.xxxxxx/` chỉ mang tính tượng trưng. Nếu hệ thống không nhận thì thử `http://libera.chat/` (trang chủ được truy cập trước đó 1 phút).

---

### Câu 4 — 0x04

**Đề bài:** Người dùng đã tải xuống 1 tệp tin nén từ cuộc trò chuyện. Tên của tệp tin nén đó là gì?

![Đề bài câu 4](images/b67_q04.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Edge `History` → bảng `downloads` (+ `downloads_url_chains`)
- Artifact: `Users\revil\Downloads\IT-security.rar:Zone.Identifier` (ZoneId=3, HostUrl Google Drive)
- Công cụ: DB Browser for SQLite; ảnh dùng `edge.py … downloads`

#### Cách làm

1. Trong `History`, truy vấn bảng `downloads` (target_path, start_time, end_time, received_bytes, total_bytes, state, tab_url).
2. Các bản tải ngày 2026-10-01 là sysmon và winrar (hoạt động bình thường). Bản ghi **id=6** ngày 2026-10-05 tải từ `drive.usercontent.google.com`, tức đúng link được gửi qua web chat ở Q3.
3. Kiểm tra chéo: ADS `Zone.Identifier` của file có `ZoneId=3` (Internet) và HostUrl là Google Drive.

![Cách làm câu 4 (1)](images/b67_q04_solve1.png)

#### Flag

- **Flag:** `IT-security.rar`
- **Flag lấy từ đâu:** Cột `target_path` của bản ghi id=6 trong bảng `downloads`: `C:\Users\revil\Downloads\IT-security.rar`.

---

### Câu 5 — 0x05

**Đề bài:** Thời gian nào tệp tin ở Q4 đã được tải xuống thành công? (UTC)

**Định dạng đáp án:** `YYYY-MM-DD HH:MM:SS`

![Đề bài câu 5](images/b67_q05.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Edge `History` → `downloads.end_time` (id=6)
- Artifact: `$Extend\$UsnJrnl:$J` (xác nhận)
- Công cụ: DB Browser for SQLite (`edge.py`); MFTECmd cho `$J` + Timeline Explorer

#### Cách làm

1. Trong bảng `downloads`, bản ghi id=6: `start_time` = 09:57:09, `end_time` = **09:57:19** (UTC), `state=1` (COMPLETE), `received_bytes = total_bytes = 68659669`, nghĩa là tải xong trọn vẹn.
2. Đối chiếu bằng `$J`: lúc 09:57:10 file `Unconfirmed 903933.crdownload` được tạo, 09:57:14 đổi tên thành `IT-security.rar` (dữ liệu đã nhận đủ). Edge chỉ ghi `end_time` sau khi quét/đóng file, nên thời điểm "tải xuống thành công" theo trình duyệt là 09:57:19.

![Cách làm câu 5 (1)](images/b67_q05_solve1.png)

![Cách làm câu 5 (2)](images/b67_q05_solve2.png)

#### Flag

- **Flag:** `2026-10-05 09:57:19`
- **Flag lấy từ đâu:** Cột `end_time` (WebKit time → UTC) của bản ghi download id=6 trong Edge History.

---

### Câu 6 — 0x06

**Đề bài:** Người dùng đã giải nén tệp tin nén và thực thi một file trong đó. Đường dẫn đầy đủ của tệp thực thi đó là gì?

**Định dạng đáp án:** `C:\XXXX\XXXX\XXXX\XXXX.exp`

![Đề bài câu 6](images/b67_q06.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Security.evtx (Event 4688, đã convert bằng EvtxECmd)
- Artifact: Prefetch `C\Windows\prefetch\MSSECURITY.EXE-7C210137.pf`
- Artifact: Amcache.hve
- Công cụ: EvtxECmd + Timeline Explorer; PECmd

#### Cách làm

1. `EvtxECmd.exe -d C\Windows\System32\winevt\logs --csv out` rồi lọc `EventId = 4688` (process creation). Sau khi giải nén IT-security.rar (WinRAR) có tiến trình `mssecurity.exe` do `explorer.exe` khởi chạy, tức là user double‑click.
2. `PECmd.exe -d C\Windows\prefetch --csv out` → file `MSSECURITY.EXE-7C210137.pf`. Danh sách FilesLoaded chứa đường dẫn đầy đủ `\USERS\REVIL\DOWNLOADS\IT-SECURITY\IT-SECURITY\MSSECURITY.EXE`.
3. Amcache cũng ghi cùng đường dẫn (xem Q7).

![Cách làm câu 6 (1)](images/b67_q06_solve1.png)

![Cách làm câu 6 (2)](images/b67_q06_solve2.png)

#### Flag

- **Flag:** `C:\Users\revil\Downloads\IT-security\IT-security\mssecurity.exe`
- **Flag lấy từ đâu:** Trường `NewProcessName` của Event 4688 (Security.evtx) lúc 10:11:49, khớp với đường dẫn trong FilesLoaded của prefetch MSSECURITY.EXE.

---

### Câu 7 — 0x07

**Đề bài:** SHA1 của tệp tin ở Q6 là gì?

![Đề bài câu 7](images/b67_q07.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `C\Windows\AppCompat\Programs\Amcache.hve` → `Root\InventoryApplicationFile`
- Công cụ: AmcacheParser (`AmcacheParser.exe -f Amcache.hve -i --csv out`) + Timeline Explorer

#### Cách làm

1. Chạy AmcacheParser trên `Amcache.hve`. File không thuộc chương trình cài đặt nên nằm ở `*_Amcache_UnassociatedFileEntries.csv`.
2. Lọc `Name = mssecurity.exe`. Cột `SHA1` là SHA1 của file (Amcache lưu dạng `0000` + SHA1, AmcacheParser đã bỏ tiền tố), `FullPath` khớp Q6.

![Cách làm câu 7 (1)](images/b67_q07_solve1.png)

#### Flag

- **Flag:** `89d43b0ea91f0f48de102a4db345478213879db1`
- **Flag lấy từ đâu:** Cột `SHA1` của dòng `mssecurity.exe` trong Amcache_UnassociatedFileEntries (key time 2026-10-05 10:11:50).
- Ghi chú: file gốc đã bị xóa khỏi triage (bị chuyển vào $Recycle.Bin), nên không tự tính hash được và Amcache là nguồn duy nhất.

---

### Câu 8 — 0x08

**Đề bài:** Tệp thực thi đã được chạy với quyền nào?

![Đề bài câu 8](images/b67_q08.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Security.evtx Event 4688, các trường `TokenElevationType`, `MandatoryLabel`
- Công cụ: EvtxECmd (đọc cột `Payload` raw JSON) + PowerShell

#### Cách làm

1. Lọc 4688 của `mssecurity.exe`. Ngay trước mỗi lần chạy (10:11:43, 10:12:06, 10:15:42) đều có `consent.exe`, tức là hộp thoại UAC hiện lên và user bấm **Yes**.
2. Trong payload: `TokenElevationType = %%1937` (*TokenElevationTypeFull*: token admin đầy đủ đã elevate) và `MandatoryLabel = S-1-16-12288` (*High Integrity*).
3. Tiến trình con `cmd.exe` mà mssecurity sinh ra sau đó chạy dưới SYSTEM. Kết luận: chương trình được chạy với quyền **Administrator**.

![Cách làm câu 8 (1)](images/b67_q08_solve1.png)

#### Flag

- **Flag:** `Administrator`
- **Flag lấy từ đâu:** 4688 của mssecurity.exe: `%%1937` (Type 2, Full token) + `S-1-16-12288` (High Mandatory Level) = chạy với quyền quản trị (Run as administrator / elevated).

---

### Câu 9 — 0x09

**Đề bài:** Tệp thực thi được chạy lần đầu vào thời gian nào?

**Định dạng đáp án:** `YYYY-MM-DD HH:MM:SS`

![Đề bài câu 9](images/b67_q09.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Prefetch `MSSECURITY.EXE-7C210137.pf`
- Artifact: Amcache key time
- Artifact: Security 4688
- Công cụ: PECmd + Timeline Explorer

#### Cách làm

1. PECmd cho `RunCount = 3`, `LastRun` = 10:15:44, `PreviousRun0` = 10:12:08, `PreviousRun1` = **10:11:50**. Với 3 lần chạy thì lần đầu tiên là `PreviousRun1`.
2. Đối chiếu: Amcache `FileKeyLastWriteTimestamp` = 10:11:50; Event 4688 đầu tiên của mssecurity.exe lúc 10:11:49.96 (prefetch ghi muộn hơn vài ms, làm tròn 10:11:50).

![Cách làm câu 9 (1)](images/b67_q09_solve1.png)

#### Flag

- **Flag:** `2026-10-05 10:11:50`
- **Flag lấy từ đâu:** `PreviousRun1` (lần chạy cũ nhất trong 3 lần) của prefetch MSSECURITY.EXE, khớp Amcache.
- Nếu không được chấp nhận thì thử `2026-10-05 10:11:49` (thời gian Event 4688).

---

### Câu 10 — 0x0A

**Đề bài:** Tổng số bytes dữ liệu mà tệp thực thi độc hại đã gửi ra ngoài mạng là bao?

![Đề bài câu 10](images/b67_q10.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `C\Windows\System32\sru\SRUDB.dat` (+ hive SOFTWARE để map tên)
- Artifact: Bảng Network Usage `{973F5D5C-1D90-4944-BE8E-24B94231A174}`
- Công cụ: SrumECmd (`SrumECmd.exe -d C --csv out`) + Timeline Explorer

#### Cách làm

1. Chạy SrumECmd trên thư mục triage. Mở `*_SrumECmd_NetworkUsages_Output.csv`.
2. Lọc `ExeInfo` chứa `mssecurity.exe` → chỉ có 1 bản ghi (user revil), `BytesReceived = 62021`, `BytesSent = 49943`.

![Cách làm câu 10 (1)](images/b67_q10_solve1.png)

#### Flag

- **Flag:** `49943`
- **Flag lấy từ đâu:** Cột `BytesSent` trong SRUM NetworkUsages của `\device\harddiskvolume3\users\revil\downloads\it-security\it-security\mssecurity.exe`.

---

### Câu 11 — 0x0B

**Đề bài:** Kẻ tấn công đã sử dụng một công cụ để xóa dữ liệu trong quá trình tấn công. Tên của công cụ đó là gì? (Không kèm extension)

![Đề bài câu 11](images/b67_q11.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Prefetch `SDELETE64.EXE-*.pf`
- Artifact: Security 4688
- Artifact: `$UsnJrnl:$J`
- Công cụ: PECmd, EvtxECmd, MFTECmd (`MFTECmd.exe -f $J -m $MFT --csv out`)

#### Cách làm

1. Trong prefetch/4688 có `C:\Users\revil\Downloads\xgame\sdelete64.exe` (Sysinternals SDelete), chạy 5 lần từ 10:52:58 đến 11:00:46 bởi PowerShell của attacker.
2. Dấu vết đặc trưng của SDelete trong `$J`: file bị `DataOverwrite` (ghi đè nội dung), sau đó bị đổi tên 26 lần `AAAAAAAAAAA.AAA` → … → `ZZZZZZZZZZZ.ZZZ`, rồi `FileDelete`. Ví dụ IT-security.rar (entry 114008) bị xóa lúc 10:53:31.

![Cách làm câu 11 (1)](images/b67_q11_solve1.png)

![Cách làm câu 11 (2)](images/b67_q11_solve2.png)

#### Flag

- **Flag:** `sdelete64`
- **Flag lấy từ đâu:** Tên executable trong prefetch `SDELETE64.EXE` / 4688 `…\xgame\sdelete64.exe`. Chuỗi rename A→Z trong $J xác nhận đây là công cụ xóa an toàn đã được dùng.

---

### Câu 12 — 0x0C

**Đề bài:** Kẻ tấn công đã sử dụng một kỹ thuật khác để đánh lạc hướng các nhà điều tra về thời gian khởi chạy chính xác của tệp thực thi ở Q6. Thời gian đã bị sửa thành ngày bao nhiêu?

**Định dạng đáp án:** `YYYY-MM-DD`

![Đề bài câu 12](images/b67_q12.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `$MFT` entry 302040 (`mssecurity.exe`, đã bị chuyển vào `$Recycle.Bin\…\$RTKD1LX\IT-security`)
- Artifact: `$J` (BasicInfoChange)
- Công cụ: MFTECmd (`MFTECmd.exe -f $MFT --csv out`) + Timeline Explorer

#### Cách làm

1. Parse `$MFT` và lọc `FileName = mssecurity.exe`.
2. So sánh `Created0x10` ($STANDARD_INFORMATION) với `Created0x30` ($FILE_NAME): $SI = **2026-08-29 12:31:46.0000000**, $FN = 2026-10-05 10:06:26. Cột `SI<FN = True` và `uSecZeros = True` (phần thập phân giây bằng 0), là dấu hiệu điển hình của **timestomping** (T1070.006).
3. `$J` ghi `BasicInfoChange` trên mssecurity.exe lúc 11:02:11, đúng lúc `Timer\Tstomp.exe` chạy (Event 4688).

![Cách làm câu 12 (1)](images/b67_q12_solve1.png)

![Cách làm câu 12 (2)](images/b67_q12_solve2.png)

#### Flag

- **Flag:** `2026-08-29`
- **Flag lấy từ đâu:** Cột `Created0x10` (thời gian tạo trong $STANDARD_INFORMATION) của MFT entry 302040 đã bị Tstomp sửa thành 2026-08-29.

---

### Câu 13 — 0x0D

**Đề bài:** Kẻ tấn công đã tải xuống 2 tệp tin nén khác trong quá trình tấn công. Phân tích theo timestamp, tên của hai tệp tin lần lượt là gì?

**Định dạng đáp án:** `A.exp, B.exp`

![Đề bài câu 13](images/b67_q13.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `$UsnJrnl:$J` (FileCreate trong `Users\revil\Downloads`)
- Artifact: Prefetch `WINRAR.EXE`
- Công cụ: MFTECmd + Timeline Explorer, PECmd

#### Cách làm

1. Lọc `$J` theo `Extension = .rar` trong `.\Users\revil\Downloads`, sắp xếp theo `UpdateTimestamp`.
2. Sau IT-security.rar (09:57) là `it_tools_set.rar` (FileCreate 10:26:50) và `xgame.rar` (FileCreate 10:50:08).
3. FilesLoaded của WINRAR.EXE cho thấy nội dung giải nén: it_tools_set.rar → `Timer\Tstomp.exe`, `Timer\Tview.exe`; xgame.rar → `xgame\ccclean.ps1`, `sdelete*.exe`.

![Cách làm câu 13 (1)](images/b67_q13_solve1.png)

![Cách làm câu 13 (2)](images/b67_q13_solve2.png)

#### Flag

- **Flag:** `it_tools_set.rar, xgame.rar`
- **Flag lấy từ đâu:** Bản ghi `FileCreate` trong `$J` (cột Name + UpdateTimestamp), xếp theo thời gian.

---

### Câu 14 — 0x0E

**Đề bài:** Do kỹ thuật ở Q12 không thể thực hiện khi tiến trình đang chạy, kẻ tấn công đã sử dụng một script khác chạy sau một khoảng thời gian cố định để thực hiện kỹ thuật đó. Tên của tệp script đó là gì?

![Đề bài câu 14](images/b67_q14.jpg)

#### Artifact / công cụ sử dụng

- Artifact: `Microsoft-Windows-PowerShell%4Operational.evtx` (4100/4104)
- Artifact: `Windows PowerShell.evtx` (400/403)
- Công cụ: EvtxECmd + Timeline Explorer

#### Cách làm

1. Lọc các log PowerShell có chứa `ccclean`.
2. 10:54:15 – Event 4100: lỗi ExecutionPolicy khi chạy script.
3. 10:55:07 – Event 4104 (ScriptBlock): `powershell -ExecutionPolicy Bypass -File .\xgame\ccclean.ps1`; 10:55:08 Event 400 (engine start, HostApplication chứa ccclean.ps1).
4. 11:02:11 – Event 403 (engine stop) của đúng phiên này. Cùng giây đó PowerShell PID 0x10E0 (4320) sinh ra `Tstomp.exe` (Q15), nghĩa là script **chờ một khoảng thời gian cố định** (đợi mssecurity.exe thoát) rồi mới timestomp.

![Cách làm câu 14 (1)](images/b67_q14_solve1.png)

#### Flag

- **Flag:** `ccclean.ps1`
- **Flag lấy từ đâu:** Event 4104/400 (PowerShell) với `-File .\xgame\ccclean.ps1`. Script nằm trong xgame.rar và là tiến trình cha của lần chạy Tstomp thành công.

---

### Câu 15 — 0x0F

**Đề bài:** Kẻ tấn công đã sử dụng 2 tệp thực thi khác từ 1 tệp tin nén ở Q13. Tìm và tính hash MD5 từ 3 yếu tố: tên của tệp thực thi được chạy cuối cùng, PID và Parent PID của nó?

**Định dạng đáp án:** `MD5(Filename.exp:PID:Parent PID)`

![Đề bài câu 15](images/b67_q15.jpg)

#### Artifact / công cụ sử dụng

- Artifact: Security.evtx Event 4688 (trường `NewProcessId`, `ProcessId` trong payload)
- Công cụ: EvtxECmd + PowerShell (tính MD5)

#### Cách làm

1. Hai file thực thi từ `it_tools_set.rar` là `Tview.exe` và `Tstomp.exe`. Lọc 4688 của `Downloads\Timer\T*.exe`.
2. Lần chạy cuối cùng: **11:02:11 `Tstomp.exe`**, `NewProcessId = 0x5C0` = **1472**, `ProcessId` (creator, tức parent) = `0x10E0` = **4320** (PowerShell chạy ccclean.ps1).
3. ⚠️ EvtxECmd map nhãn cột ngược (cột "PID" = creator, "Parent PID" = new process), nên phải đọc tên trường trong payload gốc.
4. Tính MD5 chuỗi `Tstomp.exe:1472:4320`: `[BitConverter]::ToString([Security.Cryptography.MD5]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes("Tstomp.exe:1472:4320")))`.

![Cách làm câu 15 (1)](images/b67_q15_solve1.png)

#### Flag

- **Flag:** `69fa93c28957439cfc05894912eca309`
- **Flag lấy từ đâu:** MD5("Tstomp.exe:1472:4320"), với 1472/4320 lấy từ NewProcessId/ProcessId của Event 4688 lúc 2026-10-05 11:02:11.

---

### Tổng kết

| Thời gian (UTC, 2026-10-05) | Sự kiện | Nguồn |
|---|---|---|
| 09:41–09:42 | User `revil` (máy `DESKTOP-5NMPEFL`, IP 192.168.220.131) vào web chat `web.libera.chat` | Edge History |
| 09:57:09–09:57:19 | Tải `IT-security.rar` từ Google Drive (link nhận trong chat) | Edge downloads, $J, Zone.Identifier |
| 10:00:56 | Gỡ Sysmon | Event log / Prefetch |
| 10:05:13 | Xóa event log (`wevtutil`, Security 1102) | Security.evtx |
| 10:11:50 | Chạy `mssecurity.exe` lần đầu, quyền Administrator (UAC consent) | Prefetch, Amcache, 4688 |
| 10:19:03 | mssecurity → `cmd.exe` → `powershell` (PID 0x2430), attacker điều khiển máy; gửi ra 49943 bytes | 4688, SRUM |
| 10:26:50 | Tải `it_tools_set.rar` (Tview.exe, Tstomp.exe) | $J, WinRAR prefetch |
| 10:36–10:39 | Thử Tstomp nhiều lần (thất bại vì mssecurity.exe đang chạy) | 4688 |
| 10:50:08 | Tải `xgame.rar` (sdelete64.exe, ccclean.ps1) | $J |
| 10:52:58–11:00:46 | `sdelete64` xóa an toàn IT-security.rar… (rename AAAA→ZZZZ) | Prefetch, $J |
| 10:55:07 | `powershell -ExecutionPolicy Bypass -File .\xgame\ccclean.ps1` | PowerShell 4104/400 |
| 11:02:11 | ccclean.ps1 chạy `Tstomp.exe` (PID 1472, PPID 4320): sửa $SI Created của mssecurity.exe thành 2026-08-29 | 4688, $MFT, $J |
| 11:05–11:06 | Thu thập KAPE triage | — |

**Bảng flag**

| Câu | Flag |
|---|---|
| 1 | `192.168.220.131` |
| 2 | `revilsyndromex09@proton.me` |
| 3 | `http://web.libera.chat/` |
| 4 | `IT-security.rar` |
| 5 | `2026-10-05 09:57:19` |
| 6 | `C:\Users\revil\Downloads\IT-security\IT-security\mssecurity.exe` |
| 7 | `89d43b0ea91f0f48de102a4db345478213879db1` |
| 8 | `Administrator` |
| 9 | `2026-10-05 10:11:50` |
| 10 | `49943` |
| 11 | `sdelete64` |
| 12 | `2026-08-29` |
| 13 | `it_tools_set.rar, xgame.rar` |
| 14 | `ccclean.ps1` |
| 15 | `69fa93c28957439cfc05894912eca309` |

**Bài học:** dù Sysmon bị gỡ và Security log bị xóa, vẫn dựng lại được toàn bộ chuỗi tấn công nhờ các artifact "thụ động" mà attacker không xóa: Prefetch, Amcache, SRUM, $MFT/$UsnJrnl, Edge History và các event log còn lại (PowerShell, 4688 ghi sau khi xóa log).
