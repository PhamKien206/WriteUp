#!/usr/bin/env python3
"""Render transcript thanh anh giong cua so terminal (Windows Terminal + WSL)."""
import sys, os, re
from PIL import Image, ImageDraw, ImageFont

FONT = '/mnt/c/Windows/Fonts/CascadiaMono.ttf'
if not os.path.exists(FONT):
    FONT = '/mnt/c/Windows/Fonts/consola.ttf'
SIZE = 17
PROMPT_USER = 'trung_kien@TrungKienn'
PROMPT_DIR = '/mnt/d/for/htb/bai2'
HILITE = re.compile(r'HTB\{|X2Hk2XbEJqWYsh8VdbSYg6WpG9g7|AKaPdSgV|QeThWmYq|Header OK|backup_development\.zip|development\.tc')

BG, FG = (12, 12, 12), (204, 204, 204)
GREEN, BLUE, YEL, TITLE_BG = (22, 198, 12), (59, 120, 255), (249, 241, 165), (32, 32, 32)

def render(src, dst, title):
    lines = open(src, encoding='utf-8').read().rstrip('\n').split('\n')
    lines = [l.expandtabs(8) for l in lines]
    f = ImageFont.truetype(FONT, SIZE)
    fb = ImageFont.truetype(FONT.replace('.ttf', 'b.ttf') if 'consola' in FONT else FONT, SIZE)
    cw = f.getlength('M'); lh = int(SIZE * 1.35)
    prompt = f'{PROMPT_USER}:{PROMPT_DIR}$ '
    maxc = max(len(prompt) + len(l) - 2 if l.startswith('$ ') else len(l) for l in lines)
    W = int(max(900, cw * maxc + 40)); H = 40 + lh * len(lines) + 24
    img = Image.new('RGB', (W, H), BG); d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 32], fill=TITLE_BG)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([12 + i * 20, 10, 24 + i * 20, 22], fill=c)
    d.text((80, 7), title, font=f, fill=(230, 230, 230))
    y = 42
    for l in lines:
        x = 16
        if l.startswith('$ '):
            d.text((x, y), PROMPT_USER, font=fb, fill=GREEN); x += cw * len(PROMPT_USER)
            d.text((x, y), ':', font=f, fill=FG); x += cw
            d.text((x, y), PROMPT_DIR, font=fb, fill=BLUE); x += cw * len(PROMPT_DIR)
            d.text((x, y), '$ ' + l[2:], font=f, fill=FG)
        else:
            if HILITE.search(l):
                d.rectangle([x - 4, y - 1, x + cw * len(l) + 4, y + lh - 3], fill=(60, 55, 10))
                d.text((x, y), l, font=f, fill=YEL)
            else:
                d.text((x, y), l, font=f, fill=FG)
        y += lh
    img.save(dst); print('[+]', dst, img.size)

if __name__ == '__main__':
    render(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else 'Ubuntu (WSL)')
