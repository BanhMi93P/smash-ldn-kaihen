# Held endpoint RPC protocol (historical)

> **Note:** The held UDP endpoint was removed from the current NRO because SW1's LDN IP is not
> reachable from the PC over LAN. The worker mailbox RPC implementation still exists inside the
> exploit (`exploit/main.c`), and this document plus `tools/smash_rpc.py` are kept for reference.

Once setup completes, the SW1 NRO prints `HELD endpoint ready on UDP 50000`. It keeps the Pia
session and the SW2 worker thread alive and answers UDP commands on SW1 port 50000.

## Transport

- Request: one UTF-8/ASCII line `command [args...]\n` sent by UDP to `SW1_IP:50000`.
- Response: one ASCII line, starting with `ok` or `err`.

Example:

```
python tools/smash_rpc.py 192.168.1.228 info
python tools/smash_rpc.py 192.168.1.228 peek 0x7c... 0x40
python tools/smash_rpc.py 192.168.1.228 poke 0x4f... 48454c4c4f313233
python tools/smash_rpc.py 192.168.1.228 call 0x... 0x... 0x... 0x...
python tools/smash_rpc.py 192.168.1.228 alloc 0x100
python tools/smash_rpc.py 192.168.1.228 free 0x...
```

## Commands

| command | behavior |
|---|---|
| `help` | list commands |
| `info` | `main`, `sdk`, `worker` base, fsp-srv handles, domain root, storage handle, worker packet count |
| `peek <addr> <len>` | `len <= 0x100`; runs worker `memcpy(WCTL.WDATA, addr, len)` and returns hex bytes from the 0x200 status packet |
| `poke <addr> <hex>` | `<= 0x40` bytes; stages bytes into `WSRC` via AAW, then worker `memcpy(addr, WSRC, len)` |
| `call <fn> [a0..a6]` | 7-arg G3 call: writes a0..a6 into the worker template, arms `SC_SLOT_WCALL=fn` with a single AAW write, waits < 100 ms for the next worker tick, captures `x0` (`WRES1`), resets the target to the raw `ret` stub, returns `ok <x0>` |
| `alloc <size>` | `call` to main `malloc` (`main+0x353c430`) |
| `free <ptr>` | `call` to main `free` (`main+0x353c4b0`) |

## How it maps onto the worker RPC

Each 100 ms worker iteration executes a fixed ROP body:

1. **3-arg dynamic call** (`0x64c2d0`): target from `SC_WCTL+0x18`, `x0..x2` loaded from
   `SC_WCTL+0x20/+0x28/+0x30`; `x0` stored to `SC_WCTL+0x00`. Idempotent and repeated every loop;
   used for `peek`/`poke` (`memcpy`), so NRO only rewrites args.
2. **7-arg G3 tail call**: target from `[SC_SLOT_WCALL]`, `a0..a6` from template bytes; `x0` stored
   to `SC_WCTL+0x08`. NRO writes args by AAW (2 copies), arms target with one AAW packet, waits
   for the next status packet, then resets target to the raw `ret` stub so side-effecting calls run
   once.
3. **Status packet**: 0x200 bytes from `SC_WCTL` to SW1:40004 (10 packets/s):
   - `+0x00` WRES0 (3-arg result), `+0x08` WRES1 (7-arg result), `+0x10` WCMD struct,
     `+0x18` dyn target, `+0x20/+0x28/+0x30` args, `+0x80` WDATA (0x100 bytes), `+0x180` WSRC.
4. **Sleep**: raw `svcSleepThread(100 ms)` (`sdk+0x38985c`).

After the body, a leaf `memcpy(chain, template, 0x440)` restores frames clobbered by callees and
`longjmp(jmp_buf, 1)` restarts at the chain.

## Caveats

- The 3-arg dynamic call repeats every 100 ms; only use it for idempotent operations (`memcpy`,
  reads/writes). Side-effecting operations must use the 7-arg one-shot path.
- `call` arms/resets with single AAW packets; if a packet is lost the command may need to be
  retried. `peek`/`poke` duplicate args 2× for reliability.
- While a command is being serviced (~250–400 ms), Pia traffic queues in the SW1 socket; the main
  loop drains it immediately afterwards.
- `poke` is limited to 0x40 bytes per call; `peek` to 0x100 bytes per call.
