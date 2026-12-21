#!/usr/bin/env python3
"""PC client for the held endpoint NRO (UDP port 50000 on the Switch 1 IP).

Usage:
  python smash_rpc.py <sw1-ip> info
  python smash_rpc.py <sw1-ip> peek <addr> [len]
  python smash_rpc.py <sw1-ip> poke <addr> <hexbytes>
  python smash_rpc.py <sw1-ip> call <fn> [a0 .. a6]
  python smash_rpc.py <sw1-ip> alloc [size]
  python smash_rpc.py <sw1-ip> free <ptr>
"""
import socket
import sys


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    host = sys.argv[1]
    cmd = sys.argv[2]
    args = sys.argv[3:]
    if cmd == "peek":
        if not args:
            print("peek <addr> [len]")
            return 1
        if len(args) == 1:
            args.append("0x40")
    line = " ".join([cmd] + args) + "\n"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3.0)
    s.sendto(line.encode(), (host, 50000))
    try:
        data, _ = s.recvfrom(4096)
    except socket.timeout:
        print("timeout (no reply from endpoint)")
        return 2
    text = data.decode("ascii", "replace").rstrip()
    if text.startswith("ok ") and cmd == "peek":
        raw = bytes.fromhex(text[3:])
        print(text)
        for i in range(0, len(raw), 16):
            print("  %04x  %s" % (i, raw[i:i + 16].hex()))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
