# Examples

Focused walkthroughs with real code excerpts from the NRO / protocol implementation.

| file | topic |
|---|---|
| `01_pia_handshake.md` | Pia packet crypto, compact messages, LDN join and station creation |
| `02_aaw_write.md` | Two-message UpdateMesh arbitrary 64-bit write batches |
| `03_clean_return_rop.md` | Stack-smash to clean-return ROP on the Pia thread, exfil read |
| `04_worker_rpc.md` | Persistent worker thread, deep stack, 3-arg + 7-arg mailbox RPC |
| `05_fsp_srv_ipc.md` | CMIF plain/domain packets, `sm:` → `fsp-srv` → `IStorage` |
| `06_held_endpoint.md` | Historical: driving the removed held endpoint with `tools/smash_rpc.py` |

All excerpts are from `pia/` and `exploit/main.c`; see those files for full context.
