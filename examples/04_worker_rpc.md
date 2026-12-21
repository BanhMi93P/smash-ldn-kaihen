# 04 — Persistent worker thread and mailbox RPC

## Allocate and launch

`rb_build_alloc`:
```c
malloc(0x20000) -> SC_ALLOC_PTR (0x16308 store)
dynamic memset(ptr, 0, 0x20000)
```
NRO computes `worker_base = align_up(ptr, 0x1000)` and returns it in the 0x80 status exfil.

`rb_build_worker`:
```c
CreateThread(threadType = base+0x2000, func = sdk+0x4cb9c4 /* longjmp */,
             arg = jmpbuf = base+0x2200, stack = base+0x1000, size = 0x1000, prio = 0x10);
StartThread(threadType);
```
jmp_buf: `+0x58 = x30 = OFF_G1`, `+0x68 = sp = base+0x10000`.

## Self-restoring deep-stack ROP loop

Worker layout:

```
+0x0000 IPC page (page-aligned, for fsp-srv SendSyncRequest)
+0x1000 thread stack (0x1000)
+0x2000 ThreadType
+0x2200 jmp_buf
+0x2380 inetaddr (worker status -> SW1:40004)
+0x10000 ROP chain  (sp starts here; ~56 KB callee stack below)
+0x18000 template copy of the body frames
```

Body (136 qwords, 0x440 bytes):

1. 3-arg dynamic call via `0x64c2d0`:
   `target=[SC_WCTL+0x18]`, `x0=[SC_WCTL+0x20]`, `x1=[+0x28]`, `x2=[+0x30]`,
   result `x0` stored to `SC_WCTL+0x00`.
2. 7-arg G3 call: target = `[SC_SLOT_WCALL]`, `a0..a6` in template offsets
   `0x130,0x140,0x148,0x150,0x158,0x160,0x1a0` (`x8` table fixed at `0x190`),
   result `x0` stored to `SC_WCTL+0x08`.
3. `SendTo` wrapper `0xba5c0(fd_struct, SC_WCTL, 0x200, base+0x2380, 0)` — status packet.
4. raw `svcSleepThread(100ms)` (`sdk+0x38985c`).

Tail:

```c
memcpy(chain, template, body_bytes);   // nnSdk memcpy is a leaf: no stack usage
longjmp(jmpbuf, 1);                    // sp=chain, x30=OFF_G1 -> repeats body
```

Important ABI detail: `x8` is the indirect-result register. The host SendTo wrapper writes an
`ErrorResultVariant` at `[x8]` after sending, so ROP calls pass `x8` pointing to a safe
main-scratch table (`mb+SC_X8_SEND`, `mb+SC_SLOT_WORKER_SEND-0x428`, etc.), never near the worker
stack/TLS.

## Commands from NRO

- For idempotent `memcpy` commands (`peek` / `poke`): NRO updates `SC_WARG0..2` via AAW; target is
  fixed to `main+0x39c00e0`.
- For side-effecting calls (`alloc`, `free`, 7-arg `call`):
  1. write `a0..a6` into the template (AAW, 2 copies),
  2. send a single AAW write `SC_SLOT_WCALL = fn`,
  3. wait ~170 ms for the next worker tick, read `SC_WRES1` from the status packet,
  4. send a single AAW write `SC_SLOT_WCALL = sdk+0x389860` (raw `ret` stub) to disable repeats.

The status packet (`0x200` bytes from `SC_WCTL`) is parsed by `worker_poll()`; SW1 logs changes as
`WORKER STAT #n r0=... r1=... tgt=...`.
