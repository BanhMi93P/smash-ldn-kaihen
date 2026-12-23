# kaiHEN Entrypoint Port for smash-ldn-exploit - Design

Date: 2026-12-23
Status: Draft for review
Source material: `kurumuz/ns2jb` at GitLab, commit `2da1fda3e96fca854ad8eabc38c0ce00ca00b8b6` (2026-11-27)
Payload: kaiHEN `20261201.1` (zip SHA-256 `352ab7668b3bea2aa096718bc9aef687880dcddac31ca634b1229c5d6559d1be`)
Related docs: `README.md`, `docs/architecture.md`, `docs/exploit-chain.md`, `docs/offsets.md`

## 1. Goal

Make `smash-ldn-exploit` a kaiHEN entrypoint. After the existing LDN -> Smash worker
chain on SW2, ported stages acquire FS memory from inside Smash, install retained
memory and the RO payload, stage the kaiHEN files, and start HEN.

Success: kaiHEN is running on SW2, and holding R on a native game launch opens
hbmenu on the second launch (the upstream kaiHEN outcome).

## 2. Non-goals

- Installing persistent CFW, writing NAND or changing boot state.
- Porting the SmileBASIC RPC or the PC-side Node runner; SW1 drives everything.
- Rebuilding the Switch 2 payloads (native payload, RO payload, `bootstrap.bin`,
  `hen/main`). They are read from SW1 SD and reused as shipped.
- Supporting unverified firmware versions. Unknown layout means refuse to run.
- exFAT support itself. The port uses FS's own file APIs, so it inherits whatever
  the console's FS supports; patching exFAT is a separate task.

## 3. Constraints

- Fully self-contained on SW1: the NRO drives every stage in C over LDN.
- kaiHEN files come from SW1 SD and are sent over LDN. The console SD card will
  be present at run time (none today; exFAT support may be patched separately).
- Safety first (section 9): no NAND or boot-partition writes, ever.
- The existing demo jobs and worker RPC keep working.
- Incremental, non-coauthored commits and finalized release tags (section 11).

## 4. Background: what ns2jb does

Upstream `ns2jb` is a Switch 2 FS exploit driven from SmileBASIC by a PC-side Node
orchestrator. Its pipeline (`engine/switch2/pipeline.cjs`, `hen.cjs`):

1. Qualify the SmileBASIC app worker and its RPC.
2. Acquire FS memory through a cache-alias race; prove ownership.
3. Install retained memory, own FS root/notifier objects, map a native RO payload
   through PM/RO, bind sessions, qualify the request gate, launch and activate it.
4. Qualify native process mapping and run two FS instruction challenges, then
   restore the original instructions.
5. Stage the kaiHEN release files to the SD card, start the kaiHEN bootstrap NRO
   with a prepared argument block, and verify HEN's PID.

This project already has steps 1-equivalent (Smash worker RPC) and the
fsp-srv/sm/PM IPC helpers. The port adds steps 2-5.

## 5. Architecture

```
SW1 NRO (C orchestrator, devkitA64)
   |  LDN / Pia: AAW writes + 0x200 status packets
   v
Smash worker on SW2 (mailbox RPC, native calls, fsp-srv/sm/PM IPC)
   v
FS process memory -> owned FS root -> SD staging -> kaiHEN bootstrap -> HEN
```

- SW1 NRO = orchestrator (the role of ns2jb's PC Node code).
- Smash worker = app-side execution context (the role of ns2jb's app worker).
- Console-side payloads are prebuilt and reused unchanged.

Mode selection at launch: `A` = existing demo, `X` = kaiHEN port. Inside the port a
milestone selector (`K1`..`K5`) makes each slice runnable in isolation for hardware
bring-up. Once K5 validates, `X` defaults to the full pipeline.

### Code layout

```
exploit/main.c                 existing exploit + stage driver
exploit/kaihen/stage.c/.h      stage framework, abort ladder, run record
exploit/kaihen/report.c/.h     log and proof-record mirroring
exploit/kaihen/transport.c     bulk chunk channel over AAW
exploit/kaihen/k1_fs_acquire.c FS memory acquisition (probe-reserved-gap port)
exploit/kaihen/k2_ro_install.c retained memory + RO install + gate
exploit/kaihen/k3_fs_exec.c    FS execution qualification
exploit/kaihen/k4_stage_files.c kaiHEN staging
exploit/kaihen/k5_hen_start.c  bootstrap + HEN start + cleanup
exploit/kaihen/fs_client.c     owned-root file client (open/write/read/commit)
exploit/kaihen/proofs.c        identity/consistency proofs
exploit/kaihen/sdk_constants.h generated from ns2jb sdk JSON
tools/gen_sdk_header.py        JSON -> C header generator
tests/                         host-compiled unit tests for pure logic
```

Files stay under 500 lines; shared helpers live in `exploit/kaihen/stage.h`.

## 6. Primitive mapping

ns2jb app worker (left) implemented on Smash worker primitives (right):

| ns2jb app worker            | Smash worker equivalent                          |
|-----------------------------|--------------------------------------------------|
| `read(address, n)`          | existing `peek` / `memcpy`-based read             |
| `write(address, bytes)`     | existing `write_bytes` via `memcpy`               |
| `query(address)`            | native call to SDK `svcQueryMemory` wrapper       |
| `call3(fn, a, b, c)` / call | existing 3-arg and 7-arg native call slots        |
| `allocate`/`free`/`memset`   | existing malloc/free/memset slots                 |
| `getService`/`send`/`close`  | existing fsp-srv IPC helpers                      |
| thread create/join, `longjmp`, `sleep` | existing `nn::os` thread slots         |

Worker extensions: bulk write/readback (section 8) and handle export. Everything
else already exists in this repo.

## 7. Stage pipeline

Each stage keeps upstream's proofs, bounded attempts and cleanup path, and stops
writing on the first mismatch.

### K0 - prerequisites (existing)

Worker qualified; fsp-srv plain and domain sessions open; `SetCurrentProcess` done.

### K1 - FS memory acquisition

Port of `acquire.cjs`, `memory/probe-reserved-gap.cjs` and its helpers.

- Cache-alias race against FS via the fsp-srv storage session; the FS memory
  window is read/written through the alias and every access is bounded.
- Runtime discovery of app-side geometry (scratch offsets, allocation sizes,
  mount paths) through the same proofs as upstream, instead of hard-coding
  SmileBASIC's layout.
- The race needs ~36 MB in the app process: the worker allocates staging buffers
  from Smash's `malloc` heap, not the 0x20000 ROP region.
- Firmware constants (FS/SDK layout and function offsets) come from ns2jb's
  `sdk-layout.json`/`sdk-functions.json` via `sdk_constants.h`, verified against
  the live system version before any write.
- Output: FS memory read/write proof, owned handles, and a run record.

### K2 - retained memory and RO install

Port of `install-retained` -> `layout` -> `objects(root)` -> `objects(notifier)`
-> `test-sm` -> `copy-loader-root` -> `prepare-workers` -> `package-build` ->
`bind-sessions` -> `prepare-event` -> `test-gate` -> `launch` -> `activate` ->
`handoff`.

- Native payload `ro/payload/main` and kaiHEN `ro/main` are used prebuilt.
- The NRO talks to the mapped native payload over its service port with the same
  `root-native-*` CMIF commands as upstream (`root-native-info`,
  `root-native-file-stage`, `root-native-close-handle`, ...).
- Stage records mirror upstream JSON fields into the SW1 log so upstream
  debugging notes still apply.

### K3 - FS execution qualification

Port of `process/bind-notifier`, `process/qualify`, `process/fs-execute`: two
instruction challenges executed in FS, then restoration of the original
instructions and verification that restoration succeeded. This is the first
stage proving real code execution in FS and runs before any kaiHEN staging, so a
failure aborts with FS restored.

### K4 - kaiHEN staging

See section 8. Reads the extracted release from SW1 SD (default
`sdmc:/switch/kaihen/`: `sdcard/` mirror, `bootstrap.bin`, `ro/main`), transfers
files over LDN, writes through the owned SD root, deletes replaced files, skips
files whose hash already matches, and verifies every file.

### K5 - HEN start

Port of `start-hen.cjs`. Preconditions checked live before any write: notifier
identity proof from this boot (`E+8`, `E+16` re-read), worker joined, donor
package ready, `pm:shell`/`pm:dmnt` sessions, owned FS root.

Steps: export Loader-readiness and FS process handles; build the 0x12000
bootstrap NRO image from `bootstrap.bin`; fill the 432-byte argument block
(candidate handle, channel offsets, gate words, API-worker handles, session
handles, donor mount table, PM handles, SDK thread function addresses, SM
handle, FS root, package path, FS process handle, notifier handle, RO copy
handle); map it via the RO frontend; create the SDK thread; write arguments;
execute; wait up to 60 s.

Result must be `operation == 10`, `result == 0`, `channelRestoreResult == 0`, and
`gateRestoreResult == 0` or the accepted pending value `0xea01`. The HEN PID is
recorded. A failed field is reported and the launch is never retried.

### K6 - cleanup

Remove RO donor files, close exported handles, retire FS resources (upstream
`retire()`). HEN keeps running and SD files stay; a reboot undoes everything
else. If retirement cannot be verified, write nothing further and print a
restart instruction.

## 8. Bulk transport and file staging

- Source hashes are computed on SW1 before sending; the extracted release is
  read-only on SW1.
- Chunked AAW channel: SW1 writes chunks into a Smash staging buffer (worker
  `malloc`, e.g. 0x10000); a worker `memcpy` moves each chunk to its FS-side
  destination. Sequence numbers, acknowledgement through the 0x200 status
  packets, and retransmission before the next chunk.
- File writes use FS's filesystem IPC through the owned SD root
  (open/write/read/commit) exactly like upstream `files.cjs`: canonicalized
  paths, writes confined to the SD mount, replaced files deleted first.
- Every chunk is written, read back and compared before more data is written.
  Completed files are re-verified by size and SHA-256 against the SW1 source. A
  failure deletes the partial file and aborts with FS resources still owned.
- Throughput is measured at milestone M1. If the measured rate makes the ~60 MB
  full set impractical, the same channel supports a configured subset
  (boot-critical ~300 KB, or + `hbmenu.nro`); no redesign needed.

## 9. Safety and abort model

- Write allowlist: (a) Smash process memory via the worker, (b) FS objects
  proven owned this boot, (c) SD-card paths under the canonicalized SD mount.
  NAND and system partitions are never write targets; any resolved object
  outside the allowlist is a hard abort.
- Identity proofs re-checked immediately before each write.
- Restoration ledger: every patched instruction, table entry and handle records
  its original value; restored in reverse order and verified.
- Bounded attempts, watchdogs, and no blind retries.
- Abort ladder: check fails -> stop writes -> restore -> clean up -> if
  unverifiable, halt with "restart the console". Never attempt a blind fix.
- No persistence: nothing is installed to NAND; a reboot undoes the exploit.
- Verify-only bring-up mode performs all reads and proofs with zero writes.

## 10. Verification and testing

- Host unit tests (`tests/`, host compiler) for pure ported logic: path
  normalization, CMIF builders, argument-block layout, file hash verification.
- `make -C nro` with devkitA64 for every milestone.
- Hardware validation per milestone by the owner; each run logs stage markers
  and proof records to `sdmc:/switch/smash-ldn-exploit.log`.

## 11. Milestones, commits and tags

| Milestone | Content | Exit criterion |
|---|---|---|
| M0 | framework, mode selector, safety helpers, SDK header | builds; demo unchanged |
| M1 | bulk transport into Smash buffer + readback | throughput measured |
| M2 | K1 FS acquisition | FS memory proof |
| M3 | K2 RO install + gate | gate qualified |
| M4 | K3 FS execution + restore | execution and restoration verified |
| M5 | K4 staging (test file, then release) | files verified on SD |
| M6 | K5 HEN start + K6 cleanup | HEN PID verified |
| M7 | docs and final review | docs updated |

Commit policy: one incremental commit per milestone (and smaller commits inside
a milestone where useful), conventional messages, **no `Co-Authored-By` trailer**.

Two annotated release tags, created only after hardware validation of their
milestone:

- `v0.1.0-fs-qualified` - the version **without direct kaiHEN execution**: K1-K3
  validated, no kaiHEN launch (the port stops after FS execution
  qualification, and the demo mode remains).
- `v0.2.0-kaihen` - the version **with direct kaiHEN execution**: K4-K5 validated,
  HEN started on SW2.

Both variants remain selectable at runtime; the tags mark the validated states.

For planning, the work is staged into three plans: M0-M2 (framework, transport,
FS acquisition), M3-M4 (RO install, FS execution), M5-M7 (staging, HEN start,
cleanup, docs). Each plan ends at a hardware-testable checkpoint.

## 12. Risks and mitigations

- FS race geometry tuned for SmileBASIC may not transfer to Smash. Mitigation:
  runtime discovery, upstream proofs, bounded attempts, verify-only mode. This
  is the largest unknown.
- LDN throughput may make the full ~60 MB transfer impractical. Mitigation:
  measured at M1; configurable file set.
- Firmware/SDK mismatch with ns2jb's layout. Mitigation: live version check;
  refuse to run otherwise.
- exFAT SD support pending. Mitigation: FS's own APIs; separate patch.
- Hardware iteration cost. Mitigation: each milestone is self-contained, safe
  and independently testable.
- Worker primitive gaps (e.g. handle export may need extra ROP slots).
  Mitigation: M0 includes a read-only self-test of every mapped primitive
  before any exploit stage depends on it.
