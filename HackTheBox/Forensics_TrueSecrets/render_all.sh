#!/bin/bash
cd "$(dirname "$0")"; mkdir -p images
for t in transcripts/*.txt; do python3 render.py "$t" "images/$(basename "$t" .txt).png" "trung_kien@TrungKienn: /mnt/d/for/htb/bai2"; done
