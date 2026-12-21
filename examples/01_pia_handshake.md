# 01 — Pia handshake and station setup

All work happens on SW1 (`exploit/main.c`) using libnx's LDN service and the `pia/` wire layer.

## Derive session key and packets

```c
// pia/pia.c
void derive_session_key(PiaState *st, u32 session_param) {
    // AES-128-ECB(gamekey 00..0f, SEAD_RNG(session_param) 16 bytes LE)
    sead_rng(session_param, key);
    aes128_ecb_encrypt(game_key, key, st->session_key);
}
```

`pia_build_raw_plaintext_packet` encrypts an arbitrary padded plaintext (AES-128-GCM, LDN nonce
from netid/MAC/header) into a Pia UDP packet. `pia_build_protocol_message_ex` builds a single
compact message (flags `0x1F` or `0x02` inheritance).

## LDN join sequence (SW1 NRO)

1. `ldnInitialize`, `ldnOpenStation`, unfiltered `ldnScan` (channel 0 then 6/1/11/36...), find the
   Smash PIA network (`is_smash_pia_network`).
2. `ldnConnect` (retry transient `0x82cb`), read `ldnGetNetworkInfo`/`ldnGetIpv4Address`.
3. Bind primary UDP socket `:12345`, send Pia connection request (`type1`, 9 nodes) from
   `st.our_const`/`st.our_var`/`st.our_svc`.
4. Parse host `ConnectionResponse type2` (result 3), send station ACK, then host `JoinResponse
   type1` → send type7 response + JoinRequest (`0xA1B2C3D4`), ACK JoinResponse (`joinresp_ack_id`).
5. Probe `StationProtocol type1` with `loc=1440, pub=1368, pub_size=18, priv_size=0`:
   echoed `raw_const` is the `Packet+0x5f8` StationAddress vptr → `main_base = raw_const - ...`
   and `raw_var` its low dword.

## Station2 and station3

- Auxiliary UDP sockets 40000/40001/40002 represent extra source addresses.
- Station2 (port 40001) and station3 (port 40002) are created by sending a new connection request
  from that source with a unique source constant. Station3's `StationLocation` const/var encode a
  fake vtable pointer Q (`p23_encode_const`/`p23_encode_var`):

```c
u64 Q = p17_main_base + 0x506d480ULL;
u64 c3 = p23_encode_const(Q);
u32 v3 = p23_encode_var(Q);
send_new_station_request_full(&st, p23_aux3_fd, &dst, 0x1122334455667788ULL, c3,
                              6, 6, 1, v3, 0x24681357u, st.local_ip, 40002,
                              "PROBE23_Aux3Station3");
```

Station3's slot0 payload stays alive because its sequence is never ACKed. Its payload is the fake
vtable entered by the B-grid UpdateMesh entry index 28.

Note: only the current SW2 build's dynamic values (local IP, constants, ports, host keys) are used
at runtime; none are hardcoded across rooms.
