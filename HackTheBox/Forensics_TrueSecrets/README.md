# HTB Forensics — TrueSecrets

## 📋 Đề bài

### Thông tin

- **Nền tảng:** Hack The Box (Challenge · Forensics)
- **File đề:** `TrueSecrets.raw` — memory dump Windows 7 (~200 MB, không đưa lên repo; tải trên HTB)
- **Mục tiêu:** Tìm flag dạng `HTB{...}` ẩn trong dữ liệu mà kẻ tấn công lưu trong RAM.

---

## 🛠️ Writeup

**Flag:** `HTB{570r1ng_53cr37_1n_m3m0ry_15_n07_g00d}`

- **File đề:** `TrueSecrets.raw` (memory dump Windows 7, ~200 MB)
- **Công cụ:** Volatility 3 (2.28.2), 7z/unzip, Python 3 (`cryptography`), The Sleuth Kit (`fls`, `icat`) – chạy trong WSL Ubuntu.

### Tóm tắt hướng giải

```
RAM dump ──pslist/cmdline──► TrueCrypt.exe + 7zFM.exe mở backup_development.zip
        ──filescan/dumpfiles──► backup.zip ──unzip──► development.tc (container TrueCrypt)
        ──truecrypt.Passphrase──► mật khẩu còn trong RAM: X2Hk2XbEJqWYsh8VdbSYg6WpG9g7
development.tc ──giải mã──► FAT12: malware_agent/AgentServer.cs + sessions/*.log.enc
AgentServer.cs ──key/IV DES hardcode──► giải mã log ──► flag
```

---

### Bước 1 – Xem các tiến trình đáng chú ý

```bash
vol -f TrueSecrets.raw windows.pslist
vol -f TrueSecrets.raw windows.cmdline
```

![Process](images/01_process.png)

Có hai tiến trình nổi bật:

- `TrueCrypt.exe` (PID 2128): người dùng đang dùng TrueCrypt, phần mềm mã hóa ổ đĩa/container.
- `7zFM.exe` (PID 2176) đang mở `C:\Users\IEUser\Documents\backup_development.zip`.

Như vậy dữ liệu cần tìm có thể nằm trong một container TrueCrypt bên trong file zip này.

### Bước 2 – Tìm file trong bộ nhớ (filescan)

```bash
vol -f TrueSecrets.raw windows.filescan > filescan.txt
grep -i "IEUser\\Documents" filescan.txt
```

![Filescan](images/02_filescan.png)

`backup_development.zip` nằm ở offset vật lý `0xbbf6158`. Thư mục Documents còn có `development.tc` (đuôi `.tc` là container TrueCrypt).

### Bước 3 – Dump file zip ra khỏi RAM

```bash
vol -f TrueSecrets.raw -o out windows.dumpfiles --physaddr 0xbbf6158
cp out/file.0xbbf6158.0x839339d0.DataSectionObject.backup_development.zip.dat backup.zip
```

![Dumpfiles](images/03_dumpfiles.png)

Lưu ý: offset lấy từ `filescan` là **địa chỉ vật lý**, nên phải dùng `--physaddr`. Dùng `--virtaddr` sẽ không ra kết quả nào.
File `DataSectionObject` là một zip hợp lệ chứa `development.tc` (307200 byte). Cảnh báo "data after the end of archive" chỉ là phần padding theo trang bộ nhớ ở cuối file, không ảnh hưởng gì.

### Bước 4 – Lấy passphrase TrueCrypt từ bộ nhớ

TrueCrypt có thể cache mật khẩu trong RAM của driver. Volatility 3 có sẵn plugin để trích nó ra:

```bash
vol -f TrueSecrets.raw windows.truecrypt.Passphrase
```

![Passphrase](images/04_passphrase.png)

**Passphrase:** `X2Hk2XbEJqWYsh8VdbSYg6WpG9g7`

### Bước 5 – Giải mã container `development.tc`

Cách thông thường là `cryptsetup --type tcrypt open development.tc dev` (cần root) hoặc mount bằng VeraCrypt (bật chế độ TrueCrypt).
Ở đây mình viết script [`tc_decrypt.py`](tc_decrypt.py) để giải mã mà không cần root:

1. 64 byte đầu là **salt**. Header khóa được dẫn xuất bằng PBKDF2 (thử RIPEMD-160/SHA-512/Whirlpool).
2. Giải mã header (byte 64–511) bằng AES-XTS. Nếu header đúng thì 4 byte đầu là magic `TRUE`.
3. Lấy master key ở header (offset 192) rồi giải mã vùng dữ liệu bằng AES-XTS theo từng sector 512 byte.

```bash
unzip backup.zip
python3 tc_decrypt.py development.tc X2Hk2XbEJqWYsh8VdbSYg6WpG9g7 dev_dec.img
fls -r dev_dec.img
```

![TrueCrypt](images/05_truecrypt.png)

Container dùng **PBKDF2-SHA512 + AES-XTS**. Bên trong là một hệ thống file FAT12 có:

- `malware_agent/AgentServer.cs`: mã nguồn C2 server
- `malware_agent/sessions/*.log.enc`: 3 log phiên bị mã hóa

### Bước 6 – Phân tích mã nguồn malware

```bash
icat dev_dec.img 519 > AgentServer.cs
```

![Source](images/06_source.png)

`AgentServer.cs` là một C2 server đơn giản. Nó lắng nghe ở cổng 40001, gửi lệnh tới máy nạn nhân và ghi output vào `sessions\<GUID>.log.enc`.
Mỗi dòng log là `Base64( DES-CBC( "Cmd: <lệnh>\n<output>" ) )` với:

| Tham số | Giá trị |
|---|---|
| Thuật toán | DES (`DESCryptoServiceProvider`), CBC, PKCS7 |
| Key | `AKaPdSgV` |
| IV | `QeThWmYq` |

Key và IV bị hardcode, nên chỉ cần đảo ngược quy trình là đọc được log.

### Bước 7 – Giải mã log và lấy flag

Script [`extract.sh`](extract.sh) dùng `icat` trích các file `.log.enc`. Sau đó [`decrypt_logs.py`](decrypt_logs.py) giải mã từng dòng: Base64 decode, rồi DES-CBC decrypt, rồi bỏ padding PKCS7.

```bash
bash extract.sh
python3 decrypt_logs.py sessions
```

![Flag](images/07_flag.png)

Phiên của user `greg` có lệnh `type c:\users\greg\documents\flag.txt`:

```
HTB{570r1ng_53cr37_1n_m3m0ry_15_n07_g00d}
```

---

### Bài học

- Passphrase của TrueCrypt bị **cache trong RAM**. Chỉ cần một memory dump là mở được container mã hóa ("storing secrets in memory is not good").
- Malware dùng **DES với key/IV hardcode** trong mã nguồn. Ai có mã nguồn cũng giải mã được toàn bộ log C2.

### File trong thư mục writeup

| File | Mô tả |
|---|---|
| `tc_decrypt.py` | Giải mã container TrueCrypt bằng passphrase (không cần root) |
| `extract.sh` | Trích các file `*.log.enc` từ image FAT bằng `icat` |
| `decrypt_logs.py` | Giải mã log DES của AgentServer |
| `logs/` | Output gốc của từng lệnh |
| `images/` | Ảnh chụp terminal từng bước |
| `make_transcripts.sh`, `render.py`, `render_all.sh` | Tạo lại ảnh từ output thật |
