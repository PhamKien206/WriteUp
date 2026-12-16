"""Đọc một key registry từ hive offline (regipy) - tương đương xem trong Registry Explorer.
Usage: python reg.py <hive> <key path> [filter]
"""
import sys
from regipy.registry import RegistryHive
from regipy import convert_wintime

hive, path = sys.argv[1], sys.argv[2]
filt = sys.argv[3].lower() if len(sys.argv) > 3 else None
h = RegistryHive(hive)

def walk(k, p):
    vals = list(k.iter_values())
    shown = []
    for v in vals:
        val = v.value
        if v.name == 'InternetUserName' and isinstance(val, str):
            try:
                val = '%s   (UTF-16LE -> "%s")' % (val[:40] + '...', bytes.fromhex(val).decode('utf-16le'))
            except Exception:
                pass
        line = '    %-22s = %s' % (v.name, val if not isinstance(val, bytes) else val[:60].hex())
        if filt is None or filt in line.lower():
            shown.append(line)
    if shown:
        print('[%s]  LastWrite: %s' % (p, convert_wintime(k.header.last_modified, as_json=True)))
        print('\n'.join(shown))
    for s in k.iter_subkeys():
        walk(s, p + '\\' + s.name)

walk(h.get_key(path), path)
