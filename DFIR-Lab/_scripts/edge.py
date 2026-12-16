"""Truy vấn Edge History (SQLite) - tương đương mở bằng DB Browser for SQLite.
Usage: python edge.py <History> urls|downloads
Thời gian Chrome/Edge = microseconds từ 1601-01-01 (UTC).
"""
import sqlite3, sys, datetime

def t(v):
    return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v)).strftime('%Y-%m-%d %H:%M:%S') if v else ''

c = sqlite3.connect(sys.argv[1])
if sys.argv[2] == 'urls':
    print('%-4s %-20s %-6s %s' % ('id', 'last_visit_time(UTC)', 'visits', 'url  |  title'))
    for r in c.execute("SELECT id,url,title,visit_count,last_visit_time FROM urls WHERE last_visit_time > 13435660000000000 ORDER BY last_visit_time"):
        print('%-4s %-20s %-6s %s  |  %s' % (r[0], t(r[4]), r[3], r[1][:95], r[2][:40]))
else:
    print("SELECT id,target_path,start_time,end_time,received_bytes,total_bytes,state,tab_url FROM downloads;\n")
    for r in c.execute('SELECT id,target_path,start_time,end_time,received_bytes,total_bytes,state,tab_url FROM downloads'):
        print('id=%s\n  target_path   = %s\n  start_time    = %s UTC\n  end_time      = %s UTC\n  received/total= %s / %s   state=%s (1=COMPLETE)\n  tab_url       = %s'
              % (r[0], r[1], t(r[2]), t(r[3]), r[4], r[5], r[6], r[7][:110]))
