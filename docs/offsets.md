# Smash Ultimate 13.0.5 / v2031616 offsets

All main offsets are relative to `main_base` (decompressed main NSO). All SDK offsets are relative
to `sdk_base = main_base + 0x154f4000` unless noted.

## Module relations

| item | value |
|---|---|
| main base leak (StationAddress vptr) | `main_base = vptr - 0x4f4a808` |
| nnSdk base | `main_base + 0x154f4000` (constant, verified across ASLR) |

## main gadgets / functions

| name | main offset |
|---|---|
| pivot gadget (`sub sp,x29,#0x20; ...`) | `0x49184` |
| G1 pop x19..x25,x30 | `0x5814` |
| G2 set x8 + pop | `0x464b24` |
| G3 7-arg tail call `[x8+0x428]` | `0x3e0a14` |
| store x0 -> `[x19]` | `0x16308` |
| load x0 = `[x23]` | `0x52ff90` |
| add x0, #0x28 | `0x38f6a18` |
| add x0, #0x18 | `0x38f4a54` |
| dynamic 3-arg call `ldr x4,[x0,#8]; ldr x0,[x1]; ldr x1,[x2]; ldr x2,[x3]; br x4` | `0x64c2d0` |
| parser epilogue / clean return | `0x1a80bc` |
| C wrapper entry | `0x151a920` |
| F2 copy/call wrapper | `0x166b720` |
| F2 entry used in entries | `0x507f668 - 0x10` |
| AAW write gadget | `0x3222270` |
| UpdateMesh handler | `0x198e30` |
| B-grid parser (`f4=1`) | `0x1a7ee0` |
| A-grid parser (`f4=0`) | `0x1a48a0` |
| CheckConnectionAll | `0x1a5e80` |
| main `malloc` | `0x353c430` |
| main `free` | `0x353c4b0` |
| main `memcpy` PLT | `0x39c00e0` |
| main `memset` PLT | `0x39c02a0` |
| host SendTo wrapper `0xba5c0` | `0xba5c0` |
| `nnsocketSocket` PLT | `0x39c01a0` |

## SDK offsets (`sdk_base +`)

| name | sdk offset |
|---|---|
| `longjmp` | `0x4cb9c4` |
| `memset` | `0x50a370` |
| `memcpy` | `0x4de070` (leaf, no stack) |
| `nn::os::CreateThread` 6-arg | `0x331910` |
| `nn::os::CreateThread` 7-arg | `0x3318c0` |
| `nn::os::StartThread` | `0x331980` |
| `nn::os::GetCurrentProcessHandle` | `0x3330f0` |
| `nn::sm::GetServiceHandle` | `0x369ce0` |
| `nn::sf::hipc::SendSyncRequest` | `0x367650` |
| raw `svc #0x0b` SleepThread | `0x38985c` |
| raw `svc #0x16` CloseHandle | `0x3898ec` |
| raw `ret` stub (idle target) | `0x389860` |
| `nn::os::InitializeLightEvent` | `0x32ea20` |
| `nn::os::detail::SignalLightEventImpl` | `0x32ea70` |
| `nn::os::detail::WaitLightEventImpl` | `0x32ec00` |
| `nn::os::TryWaitLightEvent` | `0x32ed70` |
| `nn::os::ClearLightEvent` | `0x32ebc0` |
| `nn::os::WaitThread` | `0x331d20` |
| `nn::os::TryWaitThread` | `0x331d00` |
| `nn::os::DestroyThread` | `0x331960` |
| `nn::os::GetCurrentThread` | `0x331c40` |
| `nn::os::GetSystemTick` | `0x332600` |
| `nn::os::GetSystemTickFrequency` | `0x332610` |
| `nn::os::GetThreadPriority` | `0x331cb0` |
| `nn::crypto::GenerateSha256Hash` | `0x176fe0` |
| raw `svc #0x08` CreateThread wrapper | `0x389834` |
| raw `svc #0x09` StartThread wrapper | `0x38984c` |
| raw `svc #0x0a` ExitThread wrapper | `0x389854` |
| raw `svc #0x18` WaitSynchronization wrapper | `0x3898fc` |
| raw `svc #0x32` SetThreadActivity wrapper | `0x389a14` |
| `nn::os` ThreadManager pointer global (`+0xF8` list head) | `0xc3ac10` |
| svc WaitForAddress / SignalToAddress wrappers | `0x389a24` / `0x389a2c` |
| `nn::socket::Socket` thunk | `0x36ae60` |
| `nn::socket::Connect` thunk | `0x36ad70` |
| `nn::socket::Send` thunk | `0x36acf0` |
| `nn::socket::Close` thunk | `0x36aeb0` |
| `nn::socket::Fcntl` | `0x36afa0` |
| `nn::socket::Poll` thunk | `0x36aef0` |

Authoritative generated form: `exploit/kaihen/sdk_constants.h`
(`tools/gen_smash_sdk_header.py` reads the local decompressed `sdk.elf`;
37 entries with guard bytes). Upstream ns2jb SDK tables do **not** match
this nnSdk build byte-for-byte, except thread `current`/`longjmp`, event
`waitAddress`/`signalAddress`, and timing `tick`/`frequency`/`priority`.

## Scratch layout (main-relative)

- `SC_OFF = 0x4f31800` inside the zero gap `0x4f3150b..0x4f35000`
- `SC_COPYBUF = +0x000`, `SC_SAVE_S = +0x100`
- X8 tables: `SC_X8_SOCK = +0x200`, `SC_X8_SEND = +0x300`, `SC_X8_DYN = +0x400`
- `SC_FD_STRUCT = +0x800`, `SC_INETADDR = +0x900`
- `SC_STACK = +0x1800` (Pia/wave ROP stack; only 640 qwords fit before the N7
  slots at `+0x2c00`, and the wave-events chain currently uses 632 qwords)
- new slots: `SC_SLOT_MALLOC = +0x2c00` ... `SC_SLOT_WCALL = +0x2c58`
- `SC_STATUS = +0x2d00`
- `SC_WCTL = +0x3300`: WRES0, WRES1, WCMD, WTGT, WARG0..2, WDATA (+0x80), WSRC (+0x180)
- `SC_WTEST = +0x3700`
