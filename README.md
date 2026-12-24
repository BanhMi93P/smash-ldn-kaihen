# smash-ldn-exploit

Remote memory-corruption exploit and in-process native worker/RPC framework for **Super Smash Bros.
Ultimate 13.0.5 (v2031616, `01006A800016E000`)** running unmodified on a Switch 2, driven from a
modded Switch 1 over **LDN / Pia local wireless**.

The project turns the peer-reachable Pia / UpdateMesh bug into a persistent in-process native
worker that provides the same class of primitives as the Seedsow/Artemis `n2h` runtime
(`main_base` / `sdk_base` leaks, arbitrary 64-bit read/write, byte-string writes, 7-argument native
calls on a deep stack, allocator calls, `fsp-srv` IPC), driven over LDN instead of a save-file Lua
HTTP launcher.

## Layout

```
pia/        Pia wire protocol, SEAD session key, AES-GCM packets, compact message builder
exploit/    Smash exploit, clean-return ROP framework, persistent worker/RPC, fsp-srv IPC
nro/        devkitA64 Makefile for the exploit NRO (builds nro/smash-ldn-exploit.nro)
examples/   Focused, self-contained walkthroughs + code excerpts for each exploit stage
docs/       Architecture, exploit chain, Pia protocol, RPC/held-endpoint notes and offsets
tools/      upload_nro.py (FTP helper), smash_rpc.py (historical PC client for the removed endpoint)
```

The two main parts are:

1. **Pia connectivity** (`pia/pia.c`, `pia/pia.h`, plus the Pia/LDN session state machine in
   `exploit/main.c`): LDN scan/connect/join, Pia connection request/response, session key and
   AES-GCM packets, compact message framing, join handshake, station2/station3 creation, UpdateMesh
   trigger, and the arbitrary-write transport (AAW).
2. **Exploitation and worker RPC** (`exploit/main.c`): main-module base leak, clean-return ROP
   chains on the Pia thread, `nn::os` worker thread with a self-restoring deep-stack ROP loop,
   mailbox-driven native call RPC, fast `peek` / `write_bytes` via worker `memcpy`, one-shot 7-arg
   `call`, and CMIF / `fsp-srv` plain + domain IPC helpers.

The former held UDP control endpoint (`UDP 50000`) has been **removed from the NRO**: the exploit
now runs its jobs to completion, logs results to SD, and waits for **+** to exit cleanly. The old
`tools/smash_rpc.py`, `docs/rpc-protocol.md`, and `examples/06_held_endpoint.md` are retained for
reference.

## Quick start

Prerequisites:

- devkitPro / devkitA64 with libnx
- A modded Switch 1 (SW1) and a Switch 2 (SW2) running stock Smash Ultimate 13.0.5, hosting a
  Local Wireless room

Build the NRO:

```powershell
$env:DEVKITPRO='C:\devkitPro'; $env:DEVKITARM='C:\devkitPro\devkitARM'; $env:DEVKITA64='C:\devkitPro\devkitA64'
$env:PATH="C:\devkitPro\devkitA64\bin;C:\devkitPro\tools\bin;C:\devkitPro\msys2\usr\bin;$env:PATH"
make -C nro
```

This produces `nro/smash-ldn-exploit.nro`. Copy it to `/switch/smash-ldn-exploit.nro` on SW1
(`python tools/upload_nro.py <SW1_IP>`).

### Launching on SW1

Launch `smash-ldn-exploit.nro` using either method:

- **Title override on Smash:** hold **R** while launching Smash Ultimate from the home menu to
  open hbmenu in application/title-override mode, then run `/switch/smash-ldn-exploit.nro`.
  This gives full application memory and LDN sees Smash's own `control.nacp`.
- **Album applet mode:** open the **Album** applet to start hbmenu, then run
  `/switch/smash-ldn-exploit.nro`. Applet mode bypasses LDN's NACP check natively (less memory).

### Running

1. SW2: host a fresh Local Wireless room in Smash.
2. SW1: launch the NRO and press **A**. It connects via LDN, completes the Pia/UpdateMesh exploit,
   runs the ROP/worker/fsp-srv jobs, logs progress to `sdmc:/switch/smash-ldn-exploit.log`, and
   prints `Done. Press + to exit.`
3. Press **+** on SW1 to tear down LDN and return to the launcher cleanly.

## Status / scope

Validated on hardware (Switch 2, Smash 13.0.5):

- LDN/Pia join + station2/station3 + UpdateMesh AAW arbitrary write
- main-module base leak, `sdk_base = main_base + 0x154f4000`
- clean-return ROP read/exfil and 4x duplicated AAW chain rewrite + pre-ROP alive probe
- persistent worker ROP loop on a 0x20000 heap region with ~56 KB callee stack headroom
- worker mailbox RPC: fast `peek` / `write_bytes` via `memcpy`, 7-arg G3 native call, one-shot
  arm/reset
- `fsp-srv` plain + domain sessions: `GetServiceHandle`, `SetCurrentProcess`, `ConvertToDomain`,
  `OpenContentStorage`, `IStorage::GetSize`, domain-routed commands
- kaiHEN M2d worker bring-up: Smash-derived SDK code table verified byte-exact on
  hardware (11/11, delta 0), LightEvent gates, `CreateThread`/`StartThread` workers
  running main-gadget chains, raw-SVC poll/join + `DestroyThread` — 13/13 workers
  joined and verified both sequentially (m2d.15) and concurrently (m2d.17)
- kaiHEN M2e concurrent wave (`wave=1`): the real 13 role plans run concurrently
  with correct gate choreography (ARM → trigger signals MASTER → cross-signals),
  valid CMIF packets in the send buffers, full per-step result logging and
  reply-buffer readback — validated end-to-end (m2e.6). Sends currently return
  errors (no per-role cloned sessions / domain packets yet); see below

Not included (explicitly out of scope / deferred):

- `fsp-srv` cache-alias heap race and PID promotion / kaiHEN privilege escalation -
  in progress: see `docs/superpowers/specs/2026-12-23-kaihen-port-design.md`
- save-slot persistence, HTTP eval server, in-game overlay/UI
- save/Mii/stage-data parser exploitation (no script/code loader in Smash save data)
- remote PC control endpoint while SW1 is in LDN (removed; the held UDP endpoint is no longer part
  of the exploit)

### kaiHEN port mode

Press **X** on the main screen to select the kaiHEN port, Up/Down to choose a
stage (0 = full pipeline), then **A** to run. M0 currently runs the primitive
self-test only; FS acquisition, RO install, staging and HEN start follow in
later milestones.

M1 adds the bulk transport: the NRO streams a pattern into a staging buffer in
Smash over LDN, reads every chunk back and reports the measured rate. Tune it
with `sdmc:/switch/kaihen.cfg` (`bulk_size=0x4000`, `pace=3`, `dup=1`).

M2a adds the operation bridge and the app session: the NRO opens `fsp-srv`,
sends `Initialize`, and closes the handle through a reusable op queue, so
later stages can issue FS requests from the ported state machine.

M2b adds the FS memory-control decisions (`memory_control.c`: `select()`,
`readBlock()`, `writeAt()` with the known-range tracking and the signed cache
plan) and the dedicated-root client (`fs_root.c`: `root-open`,
`root-initialize`, `root-clones`, `root-probe-bis`, `root-read-bis` and the
`root-native-*` policy). BIS is NAND: only the read-only USER/SYSTEM probes are
accepted and no BIS handle is ever writable. The root session also reads the
ordinary bucket-period control at storage offset `0x28000` through the real
storage handle (zero writes); the screen shows
`KAIHEN: M2b period control <32 hex digits> (gap first wave abort-control)`.

M2c adds the reserved-gap state machine (`gap_probe.c`) that sequences the
abort, hole, extent, negative and positive waves, the pinning retry, the
metadata field-copy budgets and the address proof. Its waves need the thirteen
native workers of the upstream probe, so on hardware it currently only plans
the first wave; the state machine itself is exercised by the host tests.

M2d adds the worker thread bring-up (`thread_bringup.c` plus the lifecycle
chains in `exploit/main.c`). The SDK entry points it calls come from Smash's
own `sdk.elf` (`exploit/kaihen/sdk_constants.h`, generated by
`tools/gen_smash_sdk_header.py`) — the upstream ns2jb tables are from a
different nnSdk build and do not match. The bridge byte-verifies all 11
entries before calling any. Workers are `nn::os::ThreadType` objects created
with the exported 6-arg `CreateThread` + `StartThread`, entered through SDK
`longjmp` into a main-gadget chain (G1/G2/G3 + STORE + `svcExitThread`),
because the upstream frame dispatch gadgets (`loadTable`/`call4`/
`saveResult64`) do not exist in this SDK. Poll/join use the bare
`svcWaitSynchronization` wrapper plus `DestroyThread`; the state machine is
phase-outer (all gates → all frames → create all parked → signal all → poll →
join → verify), each worker with its own frame/stack/ThreadType slot in the
layout carved from the single owned worker allocation (`worker+0x20000`).
`threads` in `sdmc:/switch/kaihen.cfg` selects 1..13 (`0` disables; default 1).
It only runs in the READY safety state and marks UNSAFE on any failure.

Both sequential (m2d.15) and concurrent (m2d.17) modes are validated on
hardware: all 13 threads created parked, then signaled, joined, verified.

Owner-run hardware check for M2b (copy the NRO to SW1, press X, stage 0, A,
connect), expected lines in `sdmc:/switch/smash-ldn-exploit.log`:

```
KAIHEN: M2a session ok (clone=... storage=... size=0x... read=0x1000/0x1000 err=0)
KAIHEN: M2b period control <32 hex digits> (gap first wave abort-control)
```

A FAILED session line, or a missing M2b line, means the storage handle or the
period read did not qualify: keep the log and stop.

Owner-run hardware check for M2d (same run, after the M2b lines):

```
KAIHEN: M2d sdk delta=0x0 (11/11 verified)
KAIHEN: M2d worker 0 thread=<16 hex digits>
KAIHEN: M2d worker 0 joined results=<...> <...> <...>
KAIHEN: M2d worker 0 verified flag=01 gate=02
KAIHEN: M2d thread bring-up done workers=13 joined=13
KAIHEN: M2d threads ok (13/13 joined)
```

The first M2d job reads every SDK entry point it will call and compares the
code against `sdk_constants.h` before any call (`delta=0x0 (11/11 verified)`
on Smash 13.0.5). A bounded-window search/shift resolver remains as a
fallback for other builds. A `KAIHEN: M2d failed at ...` line, a `STATE IS
UNSAFE` line, or a missing `M2d threads ok` means the lifecycle chain did not
qualify: keep the log, restart the console if the state is UNSAFE, and stop.

### Where we left off (2026-12-24, build m2e.18, commit `52b055f`)

- **Validated on hardware:** M0 self-test, M1 bulk transport, M2a FS sessions +
  storage reads, M2b period control, M2d bring-up 13/13 sequential (m2d.15)
  and concurrent (m2d.17), and the M2e concurrent wave with real role plans
  and valid CMIF packets (m2e.6): full gate choreography, all step results
  logged, reply buffers read back, shared completed/hole flags verified.
- **Wave sends (m2e.18):** pin/clear/preRelease succeed on the plain root
  session. Per-role requests are domain packets on cloned sessions:
  domain cmd 200 replies SFCO result 0 until the storage-open limit
  (~11 concurrent opens incl. pin's, then FS error `0x328e02`); plain
  packets and domain cmd 10 (any context tried) fail at transport
  (`0xF601`). Opened storages are now collected from replies and closed
  after the wave (plain handle + domain close-object per clone), so
  repeated runs in one boot stay under the limit. Per-role profile
  payloads replace the cmd-200 placeholders next.
- **Done since:** per-role cloned client sessions from one dedicated
  domain session (m2e.10, after GetService exhaustion in m2e.9);
  domain request packets transport-proven on clones (m2e.13 matrix);
  storage lifecycle closed out after each wave (m2e.16-18).
- **Immediate next steps:** (1) FS probe profiles on the wave (per-role
  real payloads: paths/reads/canary/commit with correct object ids,
  storage handles closed between waves); (2) FS memory writes behind
  allowlist/ledger; (3) M3 retained memory + RO install; (4) M4 FS
  qualification (`v0.1.0-fs-qualified`); (5) M5 kaiHEN SD staging;
  (6) M6 HEN start (`v0.2.0-kaihen`).
- **Hard lessons (do not repeat):** `ThreadType+0` is a manager prev-link,
  not self — nn::os calls fed through a deref gadget get the sentinel;
  never re-zero a ThreadType still linked in the manager list (call
  `DestroyThread` first); nn::os thread stacks are alias-mapped per thread;
  upstream SDK offsets/bytes do not transfer to Smash's nnSdk build —
  re-derive from the local `sdk.elf` (symbols + disassembly + hardware
  byte verification) and regenerate `sdk_constants.h`.

## Notes

- No Nintendo keys, NSO/ELF dumps or game content are included in this repository; offsets are
  derived from the user's own 13.0.5 dump and exposed as constants.
- Use only on hardware you own and in accordance with local law.
