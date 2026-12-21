# Pia 5.19 / LDN notes

## Packet format

- Header v4: magic `32 ab 98 64`, byte 4 = `0x84` (packet type/encryption), byte5 = connection id,
  BE16 packet id at +6, 8-byte nonce at +8, 16-byte AES-GCM tag at +16, ciphertext payload at +0x20.
- Max Pia packet 0x5c0 (1472) bytes.
- LDN 12-byte nonce: first 3 bytes = top 3 bytes of `CRC32(netid_le4 || source_mac6)` (as stored in
  advertise data), byte 3 = header connection id, bytes 4..11 = header nonce. Outbound uses SW1 MAC,
  inbound uses host MAC.
- Session key: AES-128-ECB(gamekey `00..0f`, SEAD_RNG(session_param) 16 bytes LE). The same key is
  also visible in the LdnProtocol object.

## Compact message header

- flags byte: bit0 msgflags, bit1 payload size, bit2 proto+port, bit3 dest64, bit4 source64; fields
  follow in that order:
  `u8 msgflags, BE16 payload_len, u8 proto + BE24 port, BE64 dest, BE64 source_const, payload`,
  padded to 4 and then 16.
- Flags `0x1F` = all fields explicit; flags `0x02` = inherit proto/port/dest/source from previous
  message in the same plaintext (used for AAW batches and final combos).
- Protocol IDs in Smash LDN: `0x14` MeshStation, `0x18` Mesh/UpdateMesh, `0x1C` SyncClock, `0x24`
  Ldn, `0x58` Rtt, `0x68` Unreliable, `0x7C` Reliable, `0x94` Session, `0xA4` MonitoringData.

## Station / UpdateMesh exploitation primitives

- `StationProtocol type1` with an OOB-parsed `StationLocation` echoes attacker-selected bytes from
  the Packet object; targeting `Packet+0x5f8` leaks the `StationAddress` vptr → `main_base`.
- Local wireless handshake: connection request type1 → host ConnectionResponse type2 (result 3)
  → ACK → host JoinResponse type1 → type7 response + JoinRequest → second JoinResponse/UpdateMesh.
- Two extra stations (ports 40001/40002) are created with crafted `StationLocation` payloads.
  Station3's slot0 payload holds a fake vtable pointer; keep it alive by never ACKing its sequence.
- CommitF4 UpdateMesh (`pkt8=1, pkt1=3`) seeds the UpdateMesh job. Each arbitrary write is a
  plaintext containing `SetF4` (`pkt8=2, pkt9=0x2c, N=0`) then a B-grid UpdateMesh
  (`pkt8=2, base=28, N>=1`) whose entry Deserialize is redirected through the fake vtable to a
  write gadget (`S[0x28] = value`).
- The handler state machine deduplicates messages with non-increasing 32-bit counters from the same
  source; all AAW/chain messages use strictly increasing counters.
