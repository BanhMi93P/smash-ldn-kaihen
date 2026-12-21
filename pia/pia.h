#pragma once
#include <switch.h>
#include <stddef.h>

typedef struct {
    u8 session_key[16];
    u8 netid[4];
    u8 our_mac[6];
    u8 host_mac[6];
    u64 our_const;
    u64 host_const;
    u32 our_var;
    u32 our_svc;
    u32 local_ip; // host-order IPv4 value (169.254.1.2 -> 0xA9FE0102)
    u32 host_ip;
    u16 port;
    u8 conn_id;
    u16 pkt_id;
    u32 ack_id;
    // Learned from host LocalProtocol Update Session / inverse request
    u32 pia_netid_val;   // Pia network id from app data (host-order u32)
    u32 local_netid;     // Pia LocalProtocol network id
    u32 host_var;
    u32 host_svc;
    u64 host_const_from_loc;
    u8 host_conn_id;
    u8 inverse_conn_id;
    int have_host_var;
} PiaState;

int pia_state_init(PiaState *st, const u8 *adv, size_t advlen,
                   const u8 *our_mac, const u8 *host_mac,
                   u32 local_ip, u32 host_ip, u16 port);

int pia_build_connection_request(PiaState *st, u8 *pkt, size_t maxpkt,
                                 size_t *pktlen, u8 protocol_port);

int pia_build_station_message(PiaState *st, const u8 *payload, size_t paylen,
                              u8 *pkt, size_t maxpkt, size_t *pktlen,
                              u8 protocol_port);
int pia_build_station_message_connected(PiaState *st, const u8 *payload, size_t paylen,
                                        u8 *pkt, size_t maxpkt, size_t *pktlen,
                                        u8 protocol_port);
int pia_build_station_message_ex(PiaState *st, const u8 *payload, size_t paylen,
                                 u8 *pkt, size_t maxpkt, size_t *pktlen,
                                 u8 protocol_port, u8 hdr_conn, u16 hdr_pid,
                                 u8 msg_flags, u64 dest_id);
int pia_build_protocol_message_ex(PiaState *st, u8 protocol_id, u8 protocol_port,
                                  const u8 *payload, size_t paylen,
                                  u8 *pkt, size_t maxpkt, size_t *pktlen,
                                  u8 hdr_conn, u16 hdr_pid,
                                  u8 msg_flags, u64 dest_id);
int pia_build_protocol_message_src(PiaState *st, u8 protocol_id, u8 protocol_port,
                                   const u8 *payload, size_t paylen,
                                   u8 *pkt, size_t maxpkt, size_t *pktlen,
                                   u8 hdr_conn, u16 hdr_pid,
                                   u8 msg_flags, u64 dest_id, u64 src_id);

// Encrypt an arbitrary plaintext buffer (length must be nonzero and a
// multiple of 16, <= 1440) into a Pia packet with the standard header.
int pia_build_raw_plaintext_packet(PiaState *st, const u8 *plain, size_t plain_len,
                                   u8 *pkt, size_t maxpkt, size_t *pktlen,
                                   u8 hdr_conn, u16 hdr_pid);

int pia_parse_local_update(PiaState *st, const u8 *payload, size_t len);

int pia_build_station_ack(const u8 *request_payload, size_t request_len,
                          u8 *payload, size_t *outlen);

int pia_build_connection_response(PiaState *st, u8 *payload, size_t maxlen,
                                  size_t *outlen, u8 msg_type, u32 ack_id);

int pia_decrypt_packet(PiaState *st, const u8 *pkt, size_t len,
                       u8 *outplain, size_t maxplain, size_t *outlen);

// Returns 0 on success and fills station payload if protocol type == 0x14.
int pia_parse_station_message(const u8 *plain, size_t len,
                              u8 *protocol_out, u32 *port_out,
                              u64 *dest_out, u64 *src_out,
                              const u8 **payload_out, size_t *paylen_out);

// Enumerate all compact messages in a decrypted Pia plaintext buffer.
// Returns 1 if message #index exists, 0 if the end of messages was reached.
// Compact fields not present in a message are inherited from the previous one;
// a flags byte of 0xFF terminates the message list (padding).
int pia_get_message(const u8 *plain, size_t len, int index,
                    u8 *protocol_out, u32 *port_out, u8 *mflags_out,
                    u64 *dest_out, u64 *src_out,
                    const u8 **payload_out, size_t *paylen_out);
