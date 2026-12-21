#include "pia.h"
#include <string.h>
#include <switch/crypto/aes.h>

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------
static void put_be16(u8 *p, u16 v) { p[0] = v >> 8; p[1] = v & 0xFF; }
static void put_be32(u8 *p, u32 v) {
    p[0] = v >> 24; p[1] = (v >> 16) & 0xFF;
    p[2] = (v >> 8) & 0xFF; p[3] = v & 0xFF;
}
static void put_be64(u8 *p, u64 v) {
    for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (56 - 8 * i));
}
static u16 get_be16(const u8 *p) { return (u16)((p[0] << 8) | p[1]); }
static u32 get_be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}
static u64 get_be64(const u8 *p) {
    u64 v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static u32 crc32_std(const u8 *data, size_t len) {
    u32 crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            u32 mask = (u32)-(int)(crc & 1);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static u64 ldn_constant_id(const u8 *m) {
    return ((u64)m[2] << 56) | ((u64)m[4] << 48) | ((u64)m[5] << 40) |
           ((u64)m[3] << 32) | ((u64)m[1] << 24) | ((u64)m[0] << 16);
}

static void rng_bytes(u8 *out, size_t n) {
    static u64 s = 0;
    if (s == 0) s = armGetSystemTick() ^ 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < n; i++) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        out[i] = (u8)(s >> 24);
    }
}

// ---------------------------------------------------------------------------
// SEAD RNG + session key derivation (0x138580/0x138620/0x1820f0)
// ---------------------------------------------------------------------------
static void sead_init(u32 st[4], u32 seed) {
    const u32 M = 0x6C078965u;
    u32 w8 = (seed ^ (seed >> 30)) * M + 1;
    u32 w10 = (w8 ^ (w8 >> 30)) * M + 2;
    u32 w11 = (w10 ^ (w10 >> 30)) * M + 3;
    u32 w9 = (w11 ^ (w11 >> 30)) * M + 4;
    st[0] = w8; st[1] = w10; st[2] = w11; st[3] = w9;
}
static u32 sead_next(u32 st[4]) {
    u32 w8 = st[0] ^ (st[0] << 11);
    u32 w9 = st[1];
    st[0] = w9;
    u32 w10 = st[2];
    u32 w11 = st[3];
    w8 ^= w8 >> 8;
    w8 ^= w11;
    w8 ^= w11 >> 19;
    st[1] = w10;
    st[2] = w11;
    st[3] = w8;
    return w8;
}

static void derive_session_key(u32 seed, u8 out_key[16]) {
    u32 st[4];
    u8 plain[16];
    sead_init(st, seed);
    for (int i = 0; i < 4; i++) {
        u32 v = sead_next(st);
        plain[i*4+0] = (u8)v;
        plain[i*4+1] = (u8)(v >> 8);
        plain[i*4+2] = (u8)(v >> 16);
        plain[i*4+3] = (u8)(v >> 24);
    }
    static const u8 game_key[16] = {
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    };
    Aes128Context ctx;
    aes128ContextCreate(&ctx, game_key, true);
    aes128EncryptBlock(&ctx, out_key, plain);
}

// ---------------------------------------------------------------------------
// AES-128-GCM (12-byte nonce, empty AAD, 16-byte tag)
// ---------------------------------------------------------------------------
static void gf_mul(u8 x[16], const u8 h[16]) {
    u8 z[16];
    u8 v[16];
    memset(z, 0, 16);
    memcpy(v, h, 16);
    for (int i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1) {
            for (int j = 0; j < 16; j++) z[j] ^= v[j];
        }
        int lsb = v[15] & 1;
        for (int j = 15; j > 0; j--) v[j] = (u8)((v[j] >> 1) | (v[j-1] << 7));
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xE1;
    }
    memcpy(x, z, 16);
}

static void ghash_block(u8 y[16], const u8 h[16], const u8 block[16]) {
    for (int i = 0; i < 16; i++) y[i] ^= block[i];
    gf_mul(y, h);
}

static void ghash_ct(u8 y[16], const u8 h[16], const u8 *ct, size_t ctlen) {
    memset(y, 0, 16);
    size_t off = 0;
    while (off < ctlen) {
        u8 blk[16];
        memset(blk, 0, 16);
        size_t n = ctlen - off;
        if (n > 16) n = 16;
        memcpy(blk, ct + off, n);
        ghash_block(y, h, blk);
        off += 16;
    }
    u8 lenblk[16];
    memset(lenblk, 0, 16);
    u64 bits = (u64)ctlen * 8;
    put_be64(lenblk + 8, bits);
    ghash_block(y, h, lenblk);
}

static void inc32(u8 ctr[16]) {
    for (int i = 15; i >= 12; i--) {
        if (++ctr[i] != 0) break;
    }
}

static void gcm_ctr(const Aes128Context *ctx, const u8 nonce[12],
                    const u8 *in, u8 *out, size_t len) {
    u8 ctr[16];
    memcpy(ctr, nonce, 12);
    ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 1;
    for (size_t off = 0; off < len; off += 16) {
        inc32(ctr);
        u8 ks[16];
        aes128EncryptBlock(ctx, ks, ctr);
        size_t n = len - off;
        if (n > 16) n = 16;
        for (size_t i = 0; i < n; i++) out[off + i] = in[off + i] ^ ks[i];
    }
}

static void gcm_encrypt(const u8 key[16], const u8 nonce[12],
                        const u8 *pt, size_t len, u8 *ct, u8 tag[16]) {
    Aes128Context ctx;
    aes128ContextCreate(&ctx, key, true);
    u8 h[16]; memset(h, 0, 16);
    aes128EncryptBlock(&ctx, h, h);
    u8 j0[16];
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    u8 ej0[16];
    aes128EncryptBlock(&ctx, ej0, j0);
    gcm_ctr(&ctx, nonce, pt, ct, len);
    u8 y[16];
    ghash_ct(y, h, ct, len);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ ej0[i];
}

static int gcm_decrypt(const u8 key[16], const u8 nonce[12],
                       const u8 *ct, size_t len, const u8 tag[16], u8 *pt) {
    Aes128Context ctx;
    aes128ContextCreate(&ctx, key, true);
    u8 h[16]; memset(h, 0, 16);
    aes128EncryptBlock(&ctx, h, h);
    u8 j0[16];
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    u8 ej0[16];
    aes128EncryptBlock(&ctx, ej0, j0);
    u8 y[16];
    ghash_ct(y, h, ct, len);
    u8 diff = 0;
    for (int i = 0; i < 16; i++) diff |= (u8)((y[i] ^ ej0[i]) ^ tag[i]);
    if (diff != 0) return -1;
    gcm_ctr(&ctx, nonce, ct, pt, len);
    return 0;
}

// ---------------------------------------------------------------------------
// Pia state + packet build/parse
// ---------------------------------------------------------------------------
int pia_state_init(PiaState *st, const u8 *adv, size_t advlen,
                   const u8 *our_mac, const u8 *host_mac,
                   u32 local_ip, u32 host_ip, u16 port) {
    memset(st, 0, sizeof(*st));
    if (advlen < 0x18) return -1;
    memcpy(st->netid, adv, 4);
    memcpy(st->our_mac, our_mac, 6);
    memcpy(st->host_mac, host_mac, 6);
    st->our_const = ldn_constant_id(our_mac);
    st->host_const = ldn_constant_id(host_mac);
    st->our_var = 0x11223344u;
    st->our_svc = crc32_std(our_mac, 6);
    st->local_ip = local_ip;
    st->host_ip = host_ip;
    st->port = port;
    st->conn_id = 0x42;
    st->pkt_id = 1;
    st->ack_id = 0x12345678u;
    st->pia_netid_val = (u32)adv[0] | ((u32)adv[1] << 8) |
                        ((u32)adv[2] << 16) | ((u32)adv[3] << 24);

    u32 seed = (u32)adv[0x0C] | ((u32)adv[0x0D] << 8) |
               ((u32)adv[0x0E] << 16) | ((u32)adv[0x0F] << 24);
    derive_session_key(seed, st->session_key);
    return 0;
}

static size_t build_station_request_payload(const PiaState *st, u8 *p) {
    static const u8 protos[9][2] = {
        {0x14,0},{0x18,0},{0x1C,0},{0x24,0},
        {0x58,0},{0x68,0},{0x7C,0},{0x94,0},{0xA4,0},
    };
    size_t o = 0;
    p[o++] = 1;                 // Connection request
    p[o++] = 9;                 // protocol count
    for (int i = 0; i < 9; i++) {
        p[o++] = protos[i][0];
        p[o++] = protos[i][1];
    }
    p[o++] = st->conn_id;       // our connection id
    p[o++] = 0;                 // is inverse request = false
    put_be64(p + o, st->host_const); o += 8; // target constant id
    put_be32(p + o, 0); o += 4;              // target variable id (ignored for non-inverse)
    p[o++] = 0;                 // inverse connection id
    // StationLocation (5.11-5.45):
    p[o++] = 6; p[o++] = 6;     // public + private IPv4 sizes
    // public
    put_be32(p + o, st->local_ip); o += 4; put_be16(p + o, st->port); o += 2;
    // private
    put_be32(p + o, st->local_ip); o += 4; put_be16(p + o, st->port); o += 2;
    // relay (none)
    put_be32(p + o, 0); o += 4; put_be16(p + o, 0); o += 2;
    put_be64(p + o, st->our_const); o += 8;
    put_be32(p + o, st->our_var); o += 4;
    put_be32(p + o, st->our_svc); o += 4;
    p[o++] = 0x15;              // natf/natm/nattype
    p[o++] = 2;                 // nat location public
    p[o++] = 0;                 // probe init
    p[o++] = 1;                 // private address available
    put_be32(p + o, st->ack_id); o += 4; // ack id
    return o;
}

int pia_build_protocol_message_ex(PiaState *st, u8 protocol_id, u8 protocol_port,
                                  const u8 *payload, size_t paylen,
                                  u8 *pkt, size_t maxpkt, size_t *pktlen,
                                  u8 hdr_conn, u16 hdr_pid,
                                  u8 msg_flags, u64 dest_id) {
    u8 msg[1600];
    size_t o = 0;
    if (paylen > 1407) return -1;
    msg[o++] = 0x1F;            // all header fields present
    msg[o++] = msg_flags;       // message flags (bit0=destination is bitmap)
    put_be16(msg + o, (u16)paylen); o += 2;
    msg[o++] = protocol_id;     // protocol type
    msg[o++] = 0; msg[o++] = 0; msg[o++] = protocol_port; // port u24 be
    put_be64(msg + o, dest_id); o += 8; // destination bitmap/constant id
    put_be64(msg + o, st->our_const); o += 8;  // source constant id
    memcpy(msg + o, payload, paylen); o += paylen;
    while (o % 4) msg[o++] = 0;

    size_t padded_len = o;
    if (padded_len % 16) padded_len += 16 - (padded_len % 16);
    if (padded_len > 1440 || 0x20 + padded_len > maxpkt) return -1;
    u8 plain[1600];
    memset(plain, 0xFF, padded_len);
    memcpy(plain, msg, o);

    u8 header_nonce[8];
    rng_bytes(header_nonce, 8);
    u8 nonce[12];
    u8 crcbuf[10];
    memcpy(crcbuf, st->netid, 4);
    memcpy(crcbuf + 4, st->our_mac, 6);
    u32 crc = crc32_std(crcbuf, 10);
    nonce[0] = (u8)(crc >> 24);
    nonce[1] = (u8)(crc >> 16);
    nonce[2] = (u8)(crc >> 8);
    nonce[3] = hdr_conn;
    memcpy(nonce + 4, header_nonce, 8);

    u8 tag[16];
    u8 ct[1600];
    gcm_encrypt(st->session_key, nonce, plain, padded_len, ct, tag);

    u8 *h = pkt;
    put_be32(h, 0x32AB9864u);
    h[4] = 0x84;
    h[5] = hdr_conn;
    put_be16(h + 6, hdr_pid);
    memcpy(h + 8, header_nonce, 8);
    memcpy(h + 16, tag, 16);
    memcpy(h + 0x20, ct, padded_len);
    *pktlen = 0x20 + padded_len;

    return 0;
}

int pia_build_protocol_message_src(PiaState *st, u8 protocol_id, u8 protocol_port,
                                   const u8 *payload, size_t paylen,
                                   u8 *pkt, size_t maxpkt, size_t *pktlen,
                                   u8 hdr_conn, u16 hdr_pid,
                                   u8 msg_flags, u64 dest_id, u64 src_id) {
    u8 msg[1600];
    size_t o = 0;
    if (paylen > 1407) return -1;
    msg[o++] = 0x1F;
    msg[o++] = msg_flags;
    put_be16(msg + o, (u16)paylen); o += 2;
    msg[o++] = protocol_id;
    msg[o++] = 0; msg[o++] = 0; msg[o++] = protocol_port;
    put_be64(msg + o, dest_id); o += 8;
    put_be64(msg + o, src_id); o += 8;
    memcpy(msg + o, payload, paylen); o += paylen;
    while (o % 4) msg[o++] = 0;

    size_t padded_len = o;
    if (padded_len % 16) padded_len += 16 - (padded_len % 16);
    if (padded_len > 1440 || 0x20 + padded_len > maxpkt) return -1;
    u8 plain[1600];
    memset(plain, 0xFF, padded_len);
    memcpy(plain, msg, o);

    u8 header_nonce[8];
    rng_bytes(header_nonce, 8);
    u8 nonce[12];
    u8 crcbuf[10];
    memcpy(crcbuf, st->netid, 4);
    memcpy(crcbuf + 4, st->our_mac, 6);
    u32 crc = crc32_std(crcbuf, 10);
    nonce[0] = (u8)(crc >> 24);
    nonce[1] = (u8)(crc >> 16);
    nonce[2] = (u8)(crc >> 8);
    nonce[3] = hdr_conn;
    memcpy(nonce + 4, header_nonce, 8);

    u8 tag[16];
    u8 ct[1600];
    gcm_encrypt(st->session_key, nonce, plain, padded_len, ct, tag);

    u8 *h = pkt;
    put_be32(h, 0x32AB9864u);
    h[4] = 0x84;
    h[5] = hdr_conn;
    put_be16(h + 6, hdr_pid);
    memcpy(h + 8, header_nonce, 8);
    memcpy(h + 16, tag, 16);
    memcpy(h + 0x20, ct, padded_len);
    *pktlen = 0x20 + padded_len;
    return 0;
}

int pia_build_raw_plaintext_packet(PiaState *st, const u8 *plain, size_t plain_len,
                                   u8 *pkt, size_t maxpkt, size_t *pktlen,
                                   u8 hdr_conn, u16 hdr_pid) {
    if (plain_len == 0 || (plain_len % 16) != 0 || plain_len > 1440) return -1;
    if (0x20 + plain_len > maxpkt) return -2;

    u8 header_nonce[8];
    rng_bytes(header_nonce, 8);
    u8 nonce[12];
    u8 crcbuf[10];
    memcpy(crcbuf, st->netid, 4);
    memcpy(crcbuf + 4, st->our_mac, 6);
    u32 crc = crc32_std(crcbuf, 10);
    nonce[0] = (u8)(crc >> 24);
    nonce[1] = (u8)(crc >> 16);
    nonce[2] = (u8)(crc >> 8);
    nonce[3] = hdr_conn;
    memcpy(nonce + 4, header_nonce, 8);

    u8 tag[16];
    u8 ct[1600];
    gcm_encrypt(st->session_key, nonce, plain, plain_len, ct, tag);

    u8 *h = pkt;
    put_be32(h, 0x32AB9864u);
    h[4] = 0x84;
    h[5] = hdr_conn;
    put_be16(h + 6, hdr_pid);
    memcpy(h + 8, header_nonce, 8);
    memcpy(h + 16, tag, 16);
    memcpy(h + 0x20, ct, plain_len);
    *pktlen = 0x20 + plain_len;
    return 0;
}

int pia_build_station_message_ex(PiaState *st, const u8 *payload, size_t paylen,
                                 u8 *pkt, size_t maxpkt, size_t *pktlen,
                                 u8 protocol_port, u8 hdr_conn, u16 hdr_pid,
                                 u8 msg_flags, u64 dest_id) {
    return pia_build_protocol_message_ex(st, 0x14, protocol_port, payload, paylen,
                                         pkt, maxpkt, pktlen, hdr_conn, hdr_pid,
                                         msg_flags, dest_id);
}

int pia_build_station_message(PiaState *st, const u8 *payload, size_t paylen,
                              u8 *pkt, size_t maxpkt, size_t *pktlen,
                              u8 protocol_port) {
    return pia_build_station_message_ex(st, payload, paylen, pkt, maxpkt, pktlen,
                                        protocol_port, 0, 0, 0x00, st->host_const);
}

int pia_build_station_message_connected(PiaState *st, const u8 *payload, size_t paylen,
                                        u8 *pkt, size_t maxpkt, size_t *pktlen,
                                        u8 protocol_port) {
    u16 pid = st->pkt_id++;
    if (st->pkt_id == 0) st->pkt_id = 1;
    return pia_build_station_message_ex(st, payload, paylen, pkt, maxpkt, pktlen,
                                        protocol_port, st->conn_id, pid, 0x00, st->host_const);
}

int pia_build_connection_request(PiaState *st, u8 *pkt, size_t maxpkt,
                                 size_t *pktlen, u8 protocol_port) {
    u8 payload[128];
    size_t paylen = build_station_request_payload(st, payload);
    return pia_build_station_message(st, payload, paylen, pkt, maxpkt, pktlen, protocol_port);
}

int pia_parse_local_update(PiaState *st, const u8 *payload, size_t len) {
    if (len < 0x30) return -1;
    if (payload[0] != 1 || payload[1] != 0x11) return -2;
    u32 local_netid = (u32)payload[0x10] | ((u32)payload[0x11] << 8) |
                      ((u32)payload[0x12] << 16) | ((u32)payload[0x13] << 24);
    u32 host_var = (u32)payload[0x14] | ((u32)payload[0x15] << 8) |
                   ((u32)payload[0x16] << 16) | ((u32)payload[0x17] << 24);
    u32 host_svc = (u32)payload[0x18] | ((u32)payload[0x19] << 8) |
                   ((u32)payload[0x1A] << 16) | ((u32)payload[0x1B] << 24);
    u64 host_const_le = 0;
    for (int i = 0; i < 8; i++) host_const_le |= (u64)payload[0x20 + i] << (8 * i);
    st->local_netid = local_netid;
    st->host_var = host_var;
    st->host_svc = host_svc;
    st->host_const_from_loc = host_const_le;
    st->have_host_var = 1;
    return 0;
}

int pia_build_station_ack(const u8 *request_payload, size_t request_len,
                          u8 *payload, size_t *outlen) {
    if (request_len < 4) return -1;
    memset(payload, 0, 8);
    payload[0] = 5; // Ack
    memcpy(payload + 4, request_payload + request_len - 4, 4);
    *outlen = 8;
    return 0;
}

int pia_build_connection_response(PiaState *st, u8 *payload, size_t maxlen,
                                  size_t *outlen, u8 msg_type, u32 ack_id) {
    // Pia 5.19 accepted Connection Response (0x39-byte header + P player infos
    // + ack id). PlayerInfo is 0xC3 bytes and Nintendo drops the last byte of
    // the last entry.
    const size_t pioff = 0x39;
    const size_t pisize = 0xC3;
    const size_t need = pioff + (pisize - 1) + 4;
    if (maxlen < need) return -1;
    if (!st->have_host_var) return -2;
    memset(payload, 0, need);
    payload[0x00] = msg_type;  // 7 = inverse/relay connection response
    payload[0x01] = 0;         // accepted
    payload[0x02] = 0x14;      // station protocol id
    payload[0x03] = 0;         // station protocol version
    payload[0x04] = 4;         // platform id: Switch
    payload[0x05] = 0;         // fragment id: all player infos
    put_be64(payload + 0x06, st->host_const);
    put_be32(payload + 0x0E, st->host_var);
    // Identification token (ASCII, 32 bytes)
    memcpy(payload + 0x12, "seedsow0000000000000000000000000", 32);
    put_be32(payload + 0x32, st->pia_netid_val);
    payload[0x36] = 1;         // number of players
    payload[0x37] = 1;         // number of participants
    payload[0x38] = 1;         // number of player infos

    u8 pi[0xC3];
    memset(pi, 0, sizeof(pi));
    memcpy(pi + 0x00, "seedsow", 7); // player name (UTF-8)
    pi[0x50] = 1;                    // player name encoding: UTF-8
    pi[0x79] = 1;                    // account name encoding: UTF-8
    pi[0x7A] = 1;                    // language (English)
    put_be64(pi + 0xBB, st->our_const); // principal id
    memcpy(payload + pioff, pi, pisize - 1); // drop last byte (Nintendo bug)
    put_be32(payload + pioff + (pisize - 1), ack_id);
    *outlen = need;
    return 0;
}

int pia_decrypt_packet(PiaState *st, const u8 *pkt, size_t len,
                       u8 *outplain, size_t maxplain, size_t *outlen) {
    if (len < 0x20 || len > 1472) return -1;
    if (get_be32(pkt) != 0x32AB9864u) return -2;
    u8 b4 = pkt[4];
    if ((b4 & 0x7F) != 4) return -3;
    int encrypted = (b4 & 0x80) != 0;
    size_t ctlen = len - 0x20;
    if (encrypted) {
        if (ctlen % 16 || ctlen > maxplain) return -4;
        u8 crcbuf[10];
        memcpy(crcbuf, st->netid, 4);
        memcpy(crcbuf + 4, st->host_mac, 6);
        u32 crc = crc32_std(crcbuf, 10);
        u8 nonce[12];
        nonce[0] = (u8)(crc >> 24);
        nonce[1] = (u8)(crc >> 16);
        nonce[2] = (u8)(crc >> 8);
        nonce[3] = pkt[5];
        memcpy(nonce + 4, pkt + 8, 8);
        if (gcm_decrypt(st->session_key, nonce, pkt + 0x20, ctlen, pkt + 16, outplain) != 0)
            return -5;
        *outlen = ctlen;
    } else {
        if (ctlen > maxplain) return -6;
        memcpy(outplain, pkt + 0x20, ctlen);
        *outlen = ctlen;
    }
    return 0;
}

int pia_get_message(const u8 *plain, size_t len, int index,
                    u8 *protocol_out, u32 *port_out, u8 *mflags_out,
                    u64 *dest_out, u64 *src_out,
                    const u8 **payload_out, size_t *paylen_out) {
    size_t off = 0;
    u8 prev_proto = 0, prev_mflags = 0;
    u32 prev_port = 0;
    u64 prev_dest = 0, prev_src = 0;
    u16 prev_len = 0;
    int cur = 0;
    while (off + 1 <= len) {
        u8 flags = plain[off];
        // 0xFF is the encryption padding fill and terminates the message list.
        // A flags byte of 0x00 is valid: it inherits every field from the
        // previous message (the host bundles e.g. two RTT messages this way).
        if (flags == 0xFF) break;
        size_t save_off = off;
        off++;
        u8 mflags = prev_mflags;
        u16 plen = prev_len;
        u8 proto = prev_proto;
        u32 port = prev_port;
        u64 dest = prev_dest, src = prev_src;
        if (flags & 1) {
            if (off + 1 > len) { off = save_off; break; }
            mflags = plain[off++];
        }
        if (flags & 2) {
            if (off + 2 > len) { off = save_off; break; }
            plen = get_be16(plain + off); off += 2;
        }
        if (flags & 4) {
            if (off + 4 > len) { off = save_off; break; }
            proto = plain[off];
            port = ((u32)plain[off+1] << 16) | ((u32)plain[off+2] << 8) | plain[off+3];
            off += 4;
        }
        if (flags & 8) {
            if (off + 8 > len) { off = save_off; break; }
            dest = get_be64(plain + off); off += 8;
        }
        if (flags & 16) {
            if (off + 8 > len) { off = save_off; break; }
            src = get_be64(plain + off); off += 8;
        }
        const u8 *pay = plain + off;
        if (plen > len - off) { off = save_off; break; }
        off += plen;
        while (off % 4) off++;
        prev_mflags = mflags; prev_proto = proto; prev_port = port;
        prev_dest = dest; prev_src = src; prev_len = plen;
        if (cur == index) {
            if (protocol_out) *protocol_out = proto;
            if (port_out) *port_out = port;
            if (mflags_out) *mflags_out = mflags;
            if (dest_out) *dest_out = dest;
            if (src_out) *src_out = src;
            if (payload_out) *payload_out = pay;
            if (paylen_out) *paylen_out = plen;
            return 1;
        }
        cur++;
        if (off >= len) break;
    }
    return 0;
}

int pia_parse_station_message(const u8 *plain, size_t len,
                              u8 *protocol_out, u32 *port_out,
                              u64 *dest_out, u64 *src_out,
                              const u8 **payload_out, size_t *paylen_out) {
    int saw_any = 0;
    for (int idx = 0; ; idx++) {
        u8 proto = 0, mflags = 0;
        u32 port = 0;
        u64 dest = 0, src = 0;
        const u8 *pay = NULL;
        size_t paylen = 0;
        if (!pia_get_message(plain, len, idx, &proto, &port, &mflags,
                             &dest, &src, &pay, &paylen))
            break;
        if (!saw_any) {
            // Always report the first message, even if it is not StationProtocol,
            // so callers can identify host broadcasts (LocalProtocol 0x24).
            *protocol_out = proto;
            *port_out = port;
            *dest_out = dest;
            *src_out = src;
            *payload_out = pay;
            *paylen_out = paylen;
            saw_any = 1;
        }
        if (proto == 0x14) {
            *protocol_out = proto;
            *port_out = port;
            *dest_out = dest;
            *src_out = src;
            *payload_out = pay;
            *paylen_out = paylen;
            return 0;
        }
    }
    return saw_any ? -2 : -1;
}
