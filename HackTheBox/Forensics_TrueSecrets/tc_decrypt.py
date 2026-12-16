#!/usr/bin/env python3
"""Giai ma container TrueCrypt (khong can root) - thu cac thuat toan hash pho bien voi AES-XTS."""
import hashlib, struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

vol, pw, out = sys.argv[1], sys.argv[2].encode(), sys.argv[3]
data = open(vol, 'rb').read()
salt, enc_hdr = data[:64], data[64:512]

def xts_dec(key64, buf, sector):
    c = Cipher(algorithms.AES(key64), modes.XTS(sector.to_bytes(16, 'little')))
    d = c.decryptor()
    return d.update(buf) + d.finalize()

for name, iters in [('ripemd160', 2000), ('sha512', 1000), ('whirlpool', 1000)]:
    try:
        key = hashlib.pbkdf2_hmac(name, pw, salt, iters, 64)
    except ValueError:
        continue
    hdr = xts_dec(key, enc_hdr, 0)
    if hdr[:4] == b'TRUE':
        print(f'[+] Header OK: PBKDF2-{name.upper()} ({iters} iter) + AES-XTS')
        ver, req = struct.unpack('>HH', hdr[4:8])
        vol_size, = struct.unpack('>Q', hdr[36:44])
        start, = struct.unpack('>Q', hdr[44:52])
        size, = struct.unpack('>Q', hdr[52:60])
        mkey = hdr[192:256]
        print(f'    magic=TRUE  version={ver:#x}  data_offset={start}  data_size={size}')
        res = bytearray()
        for i in range(size // 512):
            off = start + i * 512
            res += xts_dec(mkey, data[off:off + 512], off // 512)
        open(out, 'wb').write(res)
        print(f'[+] Da ghi volume giai ma: {out} ({len(res)} bytes)')
        break
else:
    print('[-] Sai passphrase / thuat toan khong ho tro')
