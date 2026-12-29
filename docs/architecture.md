# Architecture

```
               SW1 NRO (exploit + worker RPC self-test)
                         │  LDN / Pia over local wireless
                         ▼
                  SW2 Smash (stock, 13.0.5)
                                      ├─ Pia thread: parser / clean-return ROP jobs / AAW
                                      ├─ worker thread: persistent ROP loop + RPC mailbox
                                      └─ fsp-srv / sm / IStorage sessions
```

## Part 1 — Pia connectivity (`pia/`, `exploit/main.c` session state machine)

- `pia.c` implements the Pia 5.19 wire format: SEAD-derived AES-128 session key, AES-GCM packet
  encryption/decryption, compact message header parsing/building (flags `0x1F` explicit fields and
  `0x02` inherited fields), station protocol (`0x14`) probes, and raw plaintext packet helpers.
- `exploit/main.c` uses the libnx `ldn` service (`ldnScan`/`ldnConnect`/`ldnOpenStation`) on SW1 to
  join the SW2 room on UDP port 12345, complete the connection request/response handshake, ACK the
  first JoinResponse, join the mesh, and create the extra stations used by the exploit:
  - station1: SW1's real station (port 12345)
  - station2: second source on port 40001 (used to carry AAW UpdateMesh messages)
  - station3: third source on port 40002 whose StationLocation payload encodes a fake vtable
    pointer (`p23_encode_const` / `p23_encode_var`), kept alive by never ACKing its sequence.
- Auxiliary sockets: 40000/40001/40002 station/aux sockets, 40003 Pia-thread exfil, 40004 worker
  status/heartbeat. The former 50000 PC-held control endpoint was removed because SW1's LDN IP is
  not reachable from the PC over LAN.

## Part 2 — Exploit and worker RPC (`exploit/main.c`)

1. **Main base leak**: `StationProtocol type1` OOB echo of Packet `StationAddress` vptr leaks
   `main_base = leaked_vptr - 0x4f4a808`. `sdk_base = main_base + 0x154f4000` (constant in 13.0.5).
2. **Trigger + AAW transport**: a CommitF4 UpdateMesh (`pkt8=1, pkt1=3`) establishes the UpdateMesh
   job; each subsequent AAW packet is a two-message Pia plaintext: `SetF4` (`pkt9=0x2c`) followed by
   one or more B-grid UpdateMesh messages (`pkt8=2, base=28, N=1`). Their entry Deserialize goes
   through the fake vtable from station3 to a write gadget, yielding arbitrary 64-bit write to any
   writable host address. Batches are written 4× with 30 ms spacing in the Pia job framework.
3. **Clean-return ROP**: UpdateMesh payload `l2=0x70` calls `memcpy(S, SC_COPYBUF, 0x70)` over F2's
   saved x29/x30; the pivot gadget (`main+0x49184`) switches to a ROP stack in a zero `.data` gap
   (`main+0x4f31800..`). Gadgets pop x19..x25, set x8, perform 7-arg tail calls, and store x0;
   the tail dynamically writes the parser epilogue (`main+0x1a80bc`) into the saved x30 and returns
   cleanly to the Pia handler.
4. **Persistent worker**: after allocating a 0x20000 host buffer with main `malloc` + `memset`, the
   Pia chain calls `nn::os::CreateThread` with `entry=longjmp` and a fake jmp_buf, then
   `StartThread`. The worker runs a ROP loop (`chain=base+0x10000`, `template=base+0x18000`) whose
   body performs generic native calls and sends a 0x200-byte status UDP packet to SW1:40004, then
   sleeps 100 ms. A leaf `memcpy` restores body frames from the template before `longjmp` restarts
   the loop, keeping the reusable frames outside callee stack growth.
5. **Mailbox RPC**: shared slots in `main+0x4f34b00` (`SC_WCTL`) hold command target/args/results
   and a 0x100-byte data window. NRO writes args with AAW, arms one-shot targets with a single AAW
   write, reads results from the 0x200 status packets, and resets the target within the 100 ms loop.
6. **IPC helpers**: NRO clean-return jobs open `fsp-srv` sessions via `nn::sm::GetServiceHandle`,
   send CMIF packets through `nn::sf::hipc::SendSyncRequest` (svc `#0x22`) using the page-aligned
   worker buffer, and implement plain, control (ConvertToDomain), and domain-header packets.
   Validated: SetCurrentProcess, ConvertToDomain, OpenContentStorage, IStorage GetSize, domain
   cmd 200.
7. **Completion**: after jobs 0-10 finish, `exploit/main.c` logs the worker status and prints
   `Done. Press + to exit.`; the main loop then waits for **+** to tear down LDN cleanly. There is
   no held UDP control endpoint in the current NRO; the worker mailbox RPC code and reference client
   remain for future use.

## Memory layout (main scratch)

The `.data` zero gap `main+0x4f3150b..0x4f35000` is used as scratch:

- `SC_OFF = main+0x4f31800` (relative offsets in `exploit/main.c`)
- worker code/status slots at `SC_OFF+0x2c00..0x3090`
- ROP chain stack `SC_STACK = SC_OFF+0x1800`; the usable stack gap up to the N7
  slots at `+0x2c00` is only `0x1400` bytes = **640 qwords**. `RB_MAXQ=704` and
  `kh_tb_build_job` rejects chains with `g_rb.n >= RB_MAXQ-64` (639 qwords safe).
  The current 10-gate wave-events chain is 632 qwords; an 11-gate chain (670
  qwords) overwrote the N7 slots and crashed Smash during AAW writes.
- status / mailbox block `SC_WCTL = SC_OFF+0x3300` (WRES0/WRES1/WCMD/WTGT/WARG0..2/WDATA/WSRC)
- test scratch `SC_WTEST = SC_OFF+0x3700`

Worker allocation layout: IPC buffer at `+0x0000`, thread stack `+0x1000`, ThreadType `+0x2000`,
jmp_buf `+0x2200`, inetaddr `+0x2380`, ROP chain `+0x10000`, template `+0x18000`.

## kaiHEN port

The port re-implements upstream `kurumuz/ns2jb`'s host orchestration as SW1
NRO stages (`exploit/kaihen/`), driving the Smash worker with the same
primitives ns2jb's app worker exposes. Stage records are mirrored to the SD
log. The full design is in `docs/superpowers/specs/2026-12-23-kaihen-port-design.md`.

The M1 bulk transport streams pattern data into a staging buffer in Smash and
reads it back in 0x1000 chunks; its throughput is measured per run and can be
tuned through `sdmc:/switch/kaihen.cfg`.

The M2a operation bridge (`exploit/kaihen/exec.c`, `app_session.c`) turns the
one-shot worker jobs into a reusable op queue, and ports ns2jb's app session
bookkeeping on top of it (service opens, IPC, handle cleanup).

M2b/M2c add the memory-control decisions (`memory_control.c`), the dedicated
root client (`fs_root.c`) and the reserved-gap wave state machine
(`gap_probe.c`). The root session reads the ordinary bucket-period control
through the real storage handle before the domain read windows; no FS memory
is written until the probe's own discovery and proofs produce a target.

M2d adds the worker thread bring-up (`thread_bringup.c` and the M2d chains in
`exploit/main.c`), built entirely from Smash's own nnSdk
(`exploit/kaihen/sdk_constants.h`, generated by `tools/gen_smash_sdk_header.py`
from the local `sdk.elf`): the bridge byte-verifies all 11 SDK entry points
before calling any of them (delta 0 on this build). Workers are
`nn::os::ThreadType` objects (0x1c0 bytes) created with the exported
6-arg `CreateThread` + `StartThread` — the path the proven job2 worker uses —
entered through SDK `longjmp` into a **main-gadget chain** (G1/G2/G3 call
blocks + result STORE + `svcExitThread` tail), because the upstream
`loadTable`/`call4`/`saveResult64` dispatch gadgets do not exist in this SDK.
A worker runs a trivial plan (wait on its start gate, set its flag, signal its
done gate, exit). Poll/join use the bare `svcWaitSynchronization` wrapper on
the handle at `ThreadType+432` plus `DestroyThread` (literal slot pointer):
nn::os `TryWaitThread` cannot be fed through the dynamic-call deref gadget
(`ThreadType+0` is a manager prev-link, not self) and misreports exited
threads. `DestroyThread` unlinking matters: re-zeroing a still-linked
ThreadType crashes concurrent manager walks in game threads.

The state machine is phase-outer across workers (calloc-gates → frames →
create all parked → signal all → poll → join → verify), each worker with its
own frame region (0x4000 stride from `+0x10000`), ThreadType slot (0x200
stride) and nn::os stack buffer (the manager alias-maps thread stacks, so
concurrent workers cannot share one). Layout is carved from the single owned
worker allocation at `worker+0x20000`. `threads` in `kaihen.cfg` selects
1..13 (0 disables). Requires READY; any failure fails closed to UNSAFE.

Hardware status: sequential 13/13 validated (m2d.15); concurrent mode
validated in m2d.17 (all 13 created parked, then signaled/joined/verified;
per-worker stacks fixed an alias-mapping crash on the second create).

M2e (`wave=1` in `kaihen.cfg`) reuses the same lifecycle with the real role
plans (`kh_worker_plan`) and shared wave gates/flags/IPC buffers in the
carve: the trigger worker waits on ARM, sleeps, signals MASTER, and the
roles cross-signal hole/group/guard gates around their timed sends. Join
logs every native result (tick pairs bracket each send); a readback phase
dumps the pin/clear/preRelease/request reply buffers.

Send-path status (m2e.18 baseline; current M2f state in `AGENTS.md` and
`docs/exploit-chain.md` §7): per-role clients are CloneObject handles from
one dedicated domain session (13 separate GetService sessions exhaust
fsp-srv's budget). Pin/clear/preRelease succeed as plain packets on the
plain root session. Per-role requests are domain packets on the clones:
cmd 200 replies SFCO success until the storage-open limit (~11 concurrent
opens incl. pin's), then FS error `0x328e02`; plain packets and domain
cmd 10 fail at transport (kernel `0xF601`, remapped by SendSyncRequest to
`0x25a0b`). Opened storages are collected from replies (plain moved
handle; domain object ids per clone) and closed after the wave — plain
via svcClose, domain via close-object packets on the owning clone.
Later M2e/M2f builds replaced the placeholders with mounted-save clone
packets, the 13-role concurrent wave plans, extent selection, and the
positive 7-step alias-header install. Current waves carve 10 shared LightEvent
gates at `allocation_base+0x2000` (stride `0x20`) and flags at `+0x2400`;
per-role frame regions start at `0x10000` (stride `0x4000`), request pages at
`0x47000`, and output/canary/tail buffers at `0x54000..0x60000`. The m2f.144+
canary distance probe phase runs positive waves before opening the candidate;
current state and probe timing caveats are in `AGENTS.md` and
`docs/exploit-chain.md` §7.
