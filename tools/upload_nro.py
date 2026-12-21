#!/usr/bin/env python3
"""Upload nro/smash-ldn-exploit.nro to /switch/smash-ldn-exploit.nro on SW1 over anonymous FTP."""
import ftplib
import os
import sys

host = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.228"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "nro", "smash-ldn-exploit.nro")
ftp = ftplib.FTP()
ftp.connect(host, port, timeout=15)
ftp.login()
with open(path, "rb") as f:
    ftp.storbinary("STOR /switch/smash-ldn-exploit.nro", f)
print("uploaded", path, "->", host)
ftp.quit()
