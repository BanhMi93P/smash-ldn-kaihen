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
chains in `exploit/main.c`): `pthread_create`-equivalent, bounded `tryWait`
polling, `join`, and light-event signal/wait. Each worker runs a trivial plan
(wait on its start gate, set its flag byte, signal its done gate, exit); the
bridge joins it with a 15 s bound and checks the flag and gate bytes before
starting the next one. The bring-up layout is carved out of the single worker
allocation that job 1 already owns (`worker+0x20000`) and validated against the
raw malloc block, headroom included, so no second `malloc` runs on the exploit
path. `threads` in `sdmc:/switch/kaihen.cfg` selects how
many workers run (1..13, `0` disables; default 1). It only runs once the safety
state is READY and marks the state UNSAFE on any failure, so a bad run stops
with no further writes and a reboot restores the console.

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
KAIHEN: M2d thread bring-up start workers=1 job=<n> base=<16 hex> end=<16 hex> malloc=<16 hex> size=0x80000
KAIHEN: M2d worker 0 thread=<16 hex digits>
KAIHEN: M2d worker 0 joined retval=<16 hex digits>
KAIHEN: M2d worker 0 verified flag=01 gate=01
KAIHEN: M2d thread bring-up done workers=1 joined=1
KAIHEN: M2d threads ok (1/1 joined)
```

The first M2d job reads every SDK entry point it will call and compares the
code against `sdk_constants.h` before any call. On a mismatch the bridge
searches a bounded window around each expected offset, keeps only deltas that
are unique and 4-aligned, and applies a shift only if every found entry agrees
on one nonzero delta; it then re-reads all of them exactly at the shifted
addresses before calling anything. The log shows one
`KAIHEN: M2d search <name> expected=... matches=... found=... delta=...` line
per entry and `KAIHEN: M2d sdk delta=0x... (n/11 verified)` when a shift is
applied. Disagreement, ambiguity or a failed recheck stops the run with
`KAIHEN: M2d failed at ...: no unique SDK table shift`.

With `threads=13` the last line reads `(13/13 joined)` and one thread/join/
verify group appears per worker. A `KAIHEN: M2d failed at ...` line, a `STATE IS
UNSAFE` line, or a missing `M2d threads ok` means the lifecycle chain did not
qualify: keep the log, restart the console and stop.

## Notes

- No Nintendo keys, NSO/ELF dumps or game content are included in this repository; offsets are
  derived from the user's own 13.0.5 dump and exposed as constants.
- Use only on hardware you own and in accordance with local law.
