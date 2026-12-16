# CTF Writeups — Digital Forensics (DFIR)

Tổng hợp đề bài và writeup các bài CTF / lab mảng **Digital Forensics & Incident Response**: Windows forensics, Linux forensics, memory forensics.

## Danh sách bài

| # | Bài | Chủ đề | Evidence | Công cụ chính |
|---|-----|--------|----------|---------------|
| 1 | [Buổi 4&5 — Road to become a DFIR Expert](DFIR-Lab/01_Buoi4-5_Road-to-become-a-DFIR-Expert) | Windows forensics | KAPE triage (Case101) | Registry Explorer, MFTECmd, Timeline Explorer |
| 2 | [Buổi 6&7 — No Sysmon, No Incident Hunter, No Problem](DFIR-Lab/02_Buoi6-7_No-Sysmon-No-Incident-Hunter) | Windows forensics | KAPE triage (Case102) | MFTECmd, PECmd, EvtxECmd, SrumECmd, AmcacheParser |
| 3 | [Buổi 8 — Linux Forensics, not a big problem](DFIR-Lab/03_Buoi8_Linux-Forensics) | Linux forensics | UAC collection | strings, grep, FTK Imager |
| 4 | [Buổi 9 — Parasite](DFIR-Lab/04_Buoi9_Parasite) | Memory forensics | Windows memory dump | Volatility 3 |
| 5 | [HTB — TrueSecrets](HackTheBox/Forensics_TrueSecrets) | Memory forensics + TrueCrypt | Windows 7 memory dump | Volatility 3, Python, The Sleuth Kit |

## Cấu trúc

Mỗi bài là 1 thư mục, trong đó **`README.md` chứa cả đề bài (kịch bản, link evidence, danh sách câu hỏi) và writeup** (cách làm + flag từng câu).

```
DFIR-Lab/
  <bài>/
    README.md       # đề bài + writeup
    images/         # ảnh câu hỏi + ảnh minh hoạ lời giải
  _scripts/         # script hỗ trợ tạo ảnh / điền writeup
HackTheBox/
  Forensics_TrueSecrets/
    README.md       # đề bài + writeup
    *.py, *.sh      # script giải
    images/, logs/, transcripts/, work/
```

## Lưu ý

- File evidence (zip/raw/img, từ vài trăm MB đến vài GB) **không** được đưa vào repo vì vượt giới hạn của GitHub; link tải nằm trong phần **Đề bài** của từng README.
- Writeup chỉ phục vụ mục đích học tập.
