#!/usr/bin/env python3
"""Generate exploit/kaihen/sdk_constants.h from Smash Ultimate's own sdk.elf.

Source of truth: the decompressed nnSdk NSO of Smash Bros. Ultimate
v13.0.5 (v2031616), extracted locally to
``_private/smash-nsp/exefs/sdk.elf`` (gitignored). Every offset below was
verified three ways: the NSO symbol table, instruction-level decoding of
the function bodies, and (for the entries the M2d bridge calls) the
runtime behaviour of the already-proven job2 worker thread.

Event entries point at the *Impl bodies (WaitLightEventImpl /
SignalLightEventImpl): the exported symbols are 4-byte PLT branches to
them, and calling the impl directly takes the same (event) argument.
Thread entries are the exported nn::os wrappers (CreateThread6,
StartThread, TryWaitThread, WaitThread, DestroyThread) whose PLT targets
were resolved through the relocation table. THREAD_EXIT/SLEEP are the
bare svc #0x0A / svc #0x0B wrappers in the SDK SVC table.

Usage: gen_smash_sdk_header.py [sdk.elf] [output.h]
Defaults: _private/smash-nsp/exefs/sdk.elf, exploit/kaihen/sdk_constants.h
"""
import struct
import sys
from pathlib import Path

# (suffix, sdk-relative offset, byte count to guard, note)
ENTRIES = [
    ("EVENT_INITIALIZE",    0x32ea20, 0x30,  "nn::os::InitializeLightEvent(event, signaled, clearMode)"),
    ("EVENT_FINALIZE",      0x32ea50, 0x08,  "nn::os::FinalizeLightEvent(event)"),
    ("EVENT_SIGNAL",        0x32ea70, 0x14C, "nn::os::detail::SignalLightEventImpl(event)"),
    ("EVENT_WAIT",          0x32ec00, 0x164, "nn::os::detail::WaitLightEventImpl(event)"),
    ("EVENT_TRYWAIT",       0x32ed70, 0x4C,  "nn::os::TryWaitLightEvent(event)"),
    ("EVENT_CLEAR",         0x32ebc0, 0x2C,  "nn::os::ClearLightEvent(event)"),
    ("EVENT_WAITADDRESS",   0x389a24, 0x08,  "svc WaitForAddress wrapper"),
    ("EVENT_SIGNALADDRESS", 0x389a2c, 0x08,  "svc SignalToAddress wrapper"),
    ("THREAD_CREATE",       0x331910, 0x44,  "nn::os::CreateThread(out, entry, arg, stack, size, prio)"),
    ("THREAD_START",        0x331980, 0x14,  "nn::os::StartThread(thread)"),
    ("THREAD_DESTROY",      0x331960, 0x14,  "nn::os::DestroyThread(thread)"),
    ("THREAD_TRYWAIT",      0x331d00, 0x14,  "nn::os::TryWaitThread(thread) -> 0/1"),
    ("THREAD_WAIT",         0x331d20, 0x14,  "nn::os::WaitThread(thread) (void)"),
    ("THREAD_CURRENT",      0x331c40, 0x0C,  "nn::os::GetCurrentThread()"),
    ("THREAD_LONGJMP",      0x4cb9c4, 0x40,  "musl longjmp (byte-identical to upstream table)"),
    ("THREAD_SLEEP",        0x38985c, 0x08,  "svc #0x0B SleepThread wrapper; arg = nanoseconds"),
    ("THREAD_EXIT",         0x389854, 0x08,  "svc #0x0A ExitThread wrapper; never returns"),
    ("THREAD_SVCCREATE",    0x389834, 0x18,  "svc #0x08 CreateThread wrapper (raw option)"),
    ("THREAD_SVCSTART",     0x38984c, 0x08,  "svc #0x09 StartThread wrapper"),
    ("THREAD_SVCWAIT",      0x3898fc, 0x18,  "svc #0x18 WaitSynchronization wrapper"),
    ("THREAD_SVCACTIVITY",  0x389a14, 0x08,  "svc #0x32 SetThreadActivity wrapper"),
    ("THREAD_MANAGER_PTR",  0xc3ac10, 0x08,  "read64 -> nn::os ThreadManager pointer (list head at +0xF8)"),
    ("TIMING_TICK",         0x332600, 0x08,  "nn::os::GetSystemTick()"),
    ("TIMING_FREQUENCY",    0x332610, 0x0C,  "nn::os::GetSystemTickFrequency()"),
    ("TIMING_PRIORITY",     0x331cb0, 0x08,  "nn::os::GetThreadPriority(thread)"),
    ("HASH",                0x176fe0, 0x6C,  "nn::crypto::GenerateSha256Hash(out, outSize, in, inSize)"),
    ("MEMSET",              0x50a370, 0x138, "memset"),
    ("MEMCPY",              0x4de070, 0x358, "memcpy"),
    ("ALLOCATE",            0x3331f0, 0x34,  "nn::os::AllocateMemory(addr, size) (provisional)"),
    ("FREE",                0x3332a0, 0x34,  "nn::os::FreeMemoryPages(addr, size) (provisional)"),
    ("GETSERVICE",          0x369ce0, 0x20,  "hipc GetService wrapper used by the proven bridge jobs"),
    ("SEND",                0x367650, 0x60,  "nn::sf::hipc::SendSyncRequest(handle, buf, size)"),
    ("CLOSE",               0x3898ec, 0x08,  "svc #0x16 CloseHandle wrapper"),
    ("SOCKET",              0x36ae60, 0x04,  "nn::socket::Socket thunk (family, type, protocol)"),
    ("CONNECT",             0x36ad70, 0x04,  "nn::socket::Connect thunk (fd, sockaddr, len)"),
    ("CLOSESOCKET",         0x36aeb0, 0x04,  "nn::socket::Close thunk (fd)"),
    ("FCNTL",               0x36afa0, 0x9C,  "nn::socket::Fcntl(fd, cmd, ...)"),
    ("POLL",                0x36aef0, 0x04,  "nn::socket::Poll thunk (fds, count, timeout)"),
    ("ERRNO",               0x4cbd70, 0x04,  "__errno_location thunk"),
]


def load_segments(path):
    data = Path(path).read_bytes()
    if data[:4] != b"NSO0":
        raise SystemExit("%s: not an NSO0 image" % path)
    h = struct.unpack("<16I", data[:0x40])
    segs = [(h[4], h[5], h[6]), (h[8], h[9], h[10]), (h[12], h[13], h[14])]
    return data, segs


def read_at(data, segs, vaddr, size, label):
    for foff, va, sz in segs:
        if va <= vaddr and vaddr + size <= va + sz:
            start = foff + (vaddr - va)
            return data[start:start + size]
    raise SystemExit("%s: 0x%x+0x%x outside all segments" % (label, vaddr, size))


def c_bytes(raw):
    return "".join("\\x%02x" % byte for byte in raw)


def main(argv):
    sdk_path = argv[1] if len(argv) > 1 else "_private/smash-nsp/exefs/sdk.elf"
    out_path = argv[2] if len(argv) > 2 else "exploit/kaihen/sdk_constants.h"
    data, segs = load_segments(sdk_path)
    lines = [
        "/* Generated by tools/gen_smash_sdk_header.py from Smash v13.0.5 "
        "(v2031616) sdk.elf. Do not edit. */",
        "#ifndef KH_SDK_CONSTANTS_H",
        "#define KH_SDK_CONSTANTS_H",
        "",
    ]
    for suffix, offset, size, note in ENTRIES:
        raw = read_at(data, segs, offset, size, suffix)
        if len(raw) != size:
            raise SystemExit("%s: short read" % suffix)
        lines.append("/* %s */" % note)
        lines.append("#define KH_SDK_%s_OFF 0x%xULL" % (suffix, offset))
        lines.append("#define KH_SDK_%s_SIZE %d" % (suffix, size))
        lines.append('#define KH_SDK_%s_BYTES "%s"' % (suffix, c_bytes(raw)))
        lines.append("")
    lines.append("#endif")
    Path(out_path).write_text("\n".join(lines) + "\n")
    print("wrote %s (%d entries)" % (out_path, len(ENTRIES)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
