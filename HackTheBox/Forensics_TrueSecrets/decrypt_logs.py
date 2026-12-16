#!/usr/bin/env python3
"""Giai ma cac file *.log.enc cua AgentServer (DES-CBC, PKCS7, key/IV hardcode)."""
import base64, glob, os, sys
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives import padding

KEY, IV = b'AKaPdSgV', b'QeThWmYq'
# DES don = TripleDES voi key K|K|K
cipher = Cipher(TripleDES(KEY * 3), modes.CBC(IV))

def dec(b64):
    d = cipher.decryptor()
    raw = d.update(base64.b64decode(b64)) + d.finalize()
    u = padding.PKCS7(64).unpadder()
    return (u.update(raw) + u.finalize()).decode('utf-8', 'replace')

for f in sorted(glob.glob(os.path.join(sys.argv[1], '*.log.enc'))):
    print('=====', os.path.basename(f))
    for line in open(f):
        if line.strip():
            print(dec(line.strip()).rstrip())
