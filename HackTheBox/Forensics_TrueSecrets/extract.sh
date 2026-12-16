#!/bin/bash
cd "$(dirname "$0")/work"
mkdir -p sessions
fls -r dev_dec.img | grep '\.log\.enc' | while read -r _ _ inode name; do
  inode=${inode%:}; icat dev_dec.img "$inode" > "sessions/$name"; echo "[+] inode $inode -> sessions/$name"
done
ls -la sessions
