#!/bin/bash
# Tao transcript (lenh + output that) cho tung buoc, de render thanh anh terminal.
cd "$(dirname "$0")/.."     # -> bai2
T=writeup/transcripts; mkdir -p "$T"
col() { column -t -s $'\t'; }

{
echo '$ vol -f TrueSecrets.raw windows.pslist | grep -iE "PID|TrueCrypt|7zFM|cmd|conhost"'
grep -E "^PID|TrueCrypt|7zFM|cmd\.exe|conhost" writeup/logs/01_pslist.txt | cut -f1-3,9 | col
echo
echo '$ vol -f TrueSecrets.raw windows.cmdline | grep -iE "TrueCrypt|7zFM"'
grep -iE "TrueCrypt|7zFM" writeup/logs/01b_cmdline.txt | col
} > "$T/01_process.txt"

{
echo '$ vol -f TrueSecrets.raw windows.filescan > filescan.txt'
echo '$ grep -i "IEUser\\Documents" filescan.txt'
grep -i "IEUser\\\\Documents" filescan.txt | col
} > "$T/02_filescan.txt"

{
echo '$ vol -f TrueSecrets.raw -o out windows.dumpfiles --physaddr 0xbbf6158'
tail -n +3 writeup/logs/03b_dumpfiles.txt | col
echo
echo '$ cp out/file.0xbbf6158.0x839339d0.DataSectionObject.backup_development.zip.dat backup.zip'
echo '$ 7z l backup.zip | tail -4'
(cd out && 7z l backup.zip 2>/dev/null | tail -4)
} > "$T/03_dumpfiles.txt"

{
echo '$ vol -f TrueSecrets.raw windows.truecrypt.Passphrase'
cat writeup/logs/02_passphrase.txt | col
} > "$T/04_passphrase.txt"

{
echo '$ unzip backup.zip'
cat writeup/logs/04_unzip.txt
echo '$ python3 tc_decrypt.py development.tc X2Hk2XbEJqWYsh8VdbSYg6WpG9g7 dev_dec.img'
cat writeup/logs/05_decrypt.txt
echo '$ file dev_dec.img'
(cd writeup/work && file dev_dec.img | fold -w 110)
echo '$ fls -r dev_dec.img'
cat writeup/logs/06_fls.txt
} > "$T/05_truecrypt.txt"

{
echo '$ icat dev_dec.img 519 > AgentServer.cs && sed -n "44,61p" AgentServer.cs'
sed -n '44,61p' writeup/work/AgentServer.cs
} > "$T/06_source.txt"

{
echo '$ bash extract.sh        # icat cac file *.log.enc'
grep '^\[+\]' writeup/logs/07_extract.txt
echo '$ python3 decrypt_logs.py sessions'
cat writeup/logs/08_decrypt_logs.txt
} > "$T/07_flag.txt"
ls -la "$T"
