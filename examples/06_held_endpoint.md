# 06 — Using the held endpoint (historical)

> **Note:** The held UDP endpoint was removed from the current NRO because SW1's LDN IP is not
> reachable from the PC over LAN. This walkthrough and `tools/smash_rpc.py` are kept for reference.

Build and upload:

```powershell
$env:DEVKITPRO='C:\devkitPro'; $env:DEVKITARM='C:\devkitPro\devkitARM'; $env:DEVKITA64='C:\devkitPro\devkitA64'
$env:PATH="C:\devkitPro\devkitA64\bin;C:\devkitPro\tools\bin;C:\devkitPro\msys2\usr\bin;$env:PATH"
make -C nro
python tools/upload_nro.py 192.168.1.228
```

Run:

1. SW2 hosts a fresh Local Wireless room in Smash Ultimate 13.0.5.
2. SW1 launches the NRO in application mode (hold R on Smash from hbmenu) and presses **A**.
3. Wait for `HELD endpoint ready on UDP 50000`.
4. Drive it from PC:

```
python tools/smash_rpc.py 192.168.1.228 info
python tools/smash_rpc.py 192.168.1.228 peek 0x754af39b80 0x20
python tools/smash_rpc.py 192.168.1.228 poke 0x754af39c00 48454c4c4f313233
python tools/smash_rpc.py 192.168.1.228 peek 0x754af39c00 0x8
python tools/smash_rpc.py 192.168.1.228 alloc 0x100
python tools/smash_rpc.py 192.168.1.228 call 0x755b8995c4 0x0 0x0 0x0
python tools/smash_rpc.py 192.168.1.228 free 0x...
```

Python equivalent of a command:

```python
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
s.sendto(b"peek 0x754af39b80 0x20\n", ("192.168.1.228", 50000))
print(s.recvfrom(2048)[0].decode())
```

Notes:

- `peek` returns up to 0x100 bytes; `poke` writes up to 0x40 bytes.
- `call` is one-shot: the NRO arms the worker's G3 target with one AAW write, captures the return
  value from the next status packet, then resets it to the raw `ret` stub (`sdk+0x389860`).
- Press **+** on SW1 to exit the endpoint; the NRO tears down LDN and closes sockets.
- The worker thread loops every 100 ms; `peek`/`poke` latency is roughly 250–400 ms per command.
