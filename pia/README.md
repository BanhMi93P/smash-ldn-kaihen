# Pia connectivity

This directory contains the Pia 5.19 wire/crypto implementation and the packet builders used by
the SW1 NRO:

- `pia.h` / `pia.c`:
  - SEAD PRNG-derived AES-128 session key
  - AES-128-GCM packet encrypt/decrypt (empty AAD)
  - LDN 12-byte nonce derivation (netid + MAC + header conn id/nonce)
  - compact message parsing/building with flag inheritance and padding
  - connection request/response, station protocol, ACK, raw plaintext packet builders

The LDN session/link layer (scan, connect, join, station/aux socket setup, host handshake and
UpdateMesh AAW transport) lives in `../exploit/main.c` (`do_pia_probe`), because the exploit
state machine directly drives the Pia join phases. See `../docs/pia-protocol.md` for the wire
format and `../docs/exploit-chain.md` for how the Pia primitives are used.

Example code: `../examples/01_pia_handshake.md`.
