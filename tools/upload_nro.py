#!/usr/bin/env python3
"""Upload nro/smash-ldn-exploit-fsgate.nro to /switch/smash-ldn-exploit-fsgate.nro on SW1 over FTP."""
import ftplib
import os
import sys

host = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.142"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 21
user = sys.argv[3] if len(sys.argv) > 3 else "switch"
password = sys.argv[4] if len(sys.argv) > 4 else "switch"
name = "smash-ldn-exploit-fsgate.nro"
path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "nro", name)
ftp = ftplib.FTP()
ftp.connect(host, port, timeout=15)
ftp.login(user, password)
with open(path, "rb") as f:
    ftp.storbinary("STOR /switch/" + name, f)
print("uploaded", path, "->", host, "/switch/" + name)
ftp.quit()
