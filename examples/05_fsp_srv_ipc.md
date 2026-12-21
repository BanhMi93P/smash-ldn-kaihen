# 05 — fsp-srv IPC (CMIF plain / domain / IStorage)

All IPC is issued by NRO clean-return jobs on the Pia thread over the page-aligned page at
`worker_base+0`. The job chain:

1. dynamic `memcpy(ipc_buf, SC_IPC_PKT, 0x100)` (template built by NRO),
2. dynamic `SendSyncRequest(handle, ipc_buf, 0x1000)` (`sdk+0x367650`, svc `#0x22`),
   result captured to `SC_IPC_RC`,
3. exfil status packet + `ipc_buf` (0x100 bytes) to SW1:40003.

## CMIF builders

```c
// plain Request (type 4), optional PID special header
cmif_packet_plain(pkt, /*cmd*/ 1, zero_u64, 8, /*pid*/ 1); // SetCurrentProcess

// Control cmd 0 = ConvertToDomain (type 5)
cmif_domain_control0(pkt); // w0=5, w1=8, SFCI at 0x10, cmd 0 at 0x18

// Domain request (type 4 with 16-byte CmifDomainInHeader + SFCI)
cmif_domain_packet(pkt, /*object_id*/ 0x7d, /*cmd*/ 200, NULL, 0);
```

## Validated sequence

- h1 = `GetServiceHandle(out, "fsp-srv\0", 8)` (sdk `0x369ce0`) — plain session
- h2 = second `GetServiceHandle` — domain session
- `SetCurrentProcess` (plain cmd 1, pid) on h1 and h2 → SFCO result 0
- `ConvertToDomain` on h2 → SFCO result 0, domain object id in reply data
- h1 (still plain!): `OpenContentStorage` cmd 200 → reply `w1=0x80000008` special moves header,
  `moves[0]` = IStorage handle
- storage handle: `GetSize` cmd 4 → SFCO result 0, u64 size (observed `0x191906b0` = 421,070,512)
- h2 (domain): `domain_packet(root_id, 200, "")` → domain reply with `CmifDomainOutHeader`
  (`num_out_objects=1` at +0x10, SFCO at +0x20, result at +0x28, object id at +0x30)

Pitfall: sending a plain CMIF request on a domain-converted session makes fsp-srv/CMIF reject it
and close the session; the next `SendSyncRequest` returns normalized `0x25a0b`
(`KernelError_ConnectionClosed` 0xf601). Keep plain and domain sessions separate.
