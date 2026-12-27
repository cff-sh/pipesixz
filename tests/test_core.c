/*
 * test_core.c - Unit tests for platform-independent pipesix modules
 *
 * Covers SHA-256/HMAC/HKDF/ChaCha20-Poly1305 known-answer vectors, key
 * derivation, the PSK handshake, per-session key isolation, frame
 * encryption and tamper detection, the replay window (including
 * counter wrap), IPv6 validation and the configuration parser.
 * Run with `make check`; no root required.
 */

#include "config.h"
#include "policy.h"
#include "crypto.h"
#include "ipv6.h"
#include "logger.h"
#include "netconf.h"
#include "proto.h"
#include "stats.h"

#include <arpa/inet.h>
#if !defined(_WIN32)
#include <grp.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;
static int g_failures = 0;

static void check(int condition, const char *name)
{
    g_checks++;
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        g_failures++;
    }
}

static void digest_hex(const void *data, size_t len, char out[65])
{
    uint8_t digest[PIPESIX_SHA256_LEN];

    pipesix_sha256_oneshot(data, len, digest);
    pipesix_hex_encode(digest, sizeof(digest), out);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/*
 * Decode a hex string into out. Returns the number of bytes written,
 * or -1 when the input is malformed or does not fit.
 */
static int hex_decode(const char *hex, uint8_t *out, size_t out_size)
{
    size_t len = strlen(hex);
    size_t i;

    if (len % 2u != 0u || len / 2u > out_size) {
        return -1;
    }

    for (i = 0; i < len / 2u; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);

        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }

    return (int)(len / 2u);
}

static int parse_ipv6(const char *text, uint8_t out[16])
{
    struct in6_addr addr;

    if (inet_pton(AF_INET6, text, &addr) != 1) {
        return -1;
    }

    memcpy(out, &addr, 16);
    return 0;
}

static void test_sha256(void)
{
    char hex[65];
    uint8_t digest[PIPESIX_SHA256_LEN];
    uint8_t expected[PIPESIX_SHA256_LEN];
    pipesix_sha256_t ctx;

    digest_hex("abc", 3, hex);
    check(strcmp(hex,
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
              == 0,
          "SHA-256(\"abc\") known-answer");

    digest_hex("", 0, hex);
    check(strcmp(hex,
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
              == 0,
          "SHA-256(\"\") known-answer");

    /* Incremental hashing must match the one-shot result. */
    pipesix_sha256_init(&ctx);
    pipesix_sha256_update(&ctx, "a", 1);
    pipesix_sha256_update(&ctx, "b", 1);
    pipesix_sha256_update(&ctx, "c", 1);
    pipesix_sha256_final(&ctx, digest);
    pipesix_sha256_oneshot("abc", 3, expected);
    check(memcmp(digest, expected, sizeof(digest)) == 0,
          "SHA-256 incremental update");
}

static void test_hmac(void)
{
    uint8_t key[20];
    uint8_t tag[PIPESIX_SHA256_LEN];
    char hex[65];

    memset(key, 0x0b, sizeof(key));
    pipesix_hmac_sha256(key, sizeof(key), "Hi There", 8, tag);
    pipesix_hex_encode(tag, sizeof(tag), hex);
    check(strcmp(hex,
                 "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
              == 0,
          "HMAC-SHA256 RFC 4231 case 1");
}

/*
 * HKDF-SHA256, RFC 5869 test case 1.
 */
static void test_hkdf(void)
{
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t okm[42];
    uint8_t expected[42];
    int i;

    memset(ikm, 0x0b, sizeof(ikm));
    for (i = 0; i < (int)sizeof(salt); i++) {
        salt[i] = (uint8_t)i;
    }
    for (i = 0; i < (int)sizeof(info); i++) {
        info[i] = (uint8_t)(0xf0 + i);
    }

    check(hex_decode("3cb25f25faacd57a90434f64d0362f2a"
                     "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                     "34007208d5b887185865",
                     expected, sizeof(expected)) == 42,
          "decode HKDF vector");

    pipesix_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt),
                        info, sizeof(info), okm, sizeof(okm));

    check(memcmp(okm, expected, sizeof(expected)) == 0,
          "HKDF-SHA256 RFC 5869 case 1");
}

/*
 * ChaCha20 block function, RFC 8439 section 2.3.2.
 */
static void test_chacha20_block(void)
{
    static const char *expected_hex =
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e";
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t expected[64];
    uint8_t block[64];
    int i;

    for (i = 0; i < (int)sizeof(key); i++) {
        key[i] = (uint8_t)i;
    }

    check(hex_decode("000000090000004a00000000", nonce, sizeof(nonce)) == 12,
          "decode ChaCha20 nonce");
    check(hex_decode(expected_hex, expected, sizeof(expected)) == 64,
          "decode ChaCha20 block vector");

    memset(block, 0, sizeof(block));
    pipesix_chacha20_xor(key, nonce, 1u, block, sizeof(block));

    check(memcmp(block, expected, sizeof(expected)) == 0,
          "ChaCha20 block RFC 8439 2.3.2");
}

/*
 * ChaCha20 encryption, RFC 8439 section 2.4.2.
 */
static void test_chacha20_encrypt(void)
{
    static const char plaintext[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    static const char *ciphertext_hex =
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d";
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t expected[256];
    uint8_t buffer[sizeof(plaintext)];
    size_t plain_len = sizeof(plaintext) - 1u;
    int expected_len;
    int i;

    for (i = 0; i < (int)sizeof(key); i++) {
        key[i] = (uint8_t)i;
    }

    check(hex_decode("000000000000004a00000000", nonce, sizeof(nonce)) == 12,
          "decode ChaCha20 encryption nonce");

    expected_len = hex_decode(ciphertext_hex, expected, sizeof(expected));
    check(expected_len == (int)plain_len,
          "ChaCha20 encryption vector length");

    memcpy(buffer, plaintext, plain_len);
    pipesix_chacha20_xor(key, nonce, 1u, buffer, plain_len);

    check(memcmp(buffer, expected, plain_len) == 0,
          "ChaCha20 encryption RFC 8439 2.4.2");

    /* The transformation is its own inverse. */
    pipesix_chacha20_xor(key, nonce, 1u, buffer, plain_len);
    check(memcmp(buffer, plaintext, plain_len) == 0,
          "ChaCha20 round trip");
}

/*
 * ChaCha20-Poly1305 AEAD, RFC 8439 section 2.8.2.
 *
 * This vector exercises ChaCha20 (keystream and block 0 for the
 * Poly1305 one-time key) and Poly1305 together, so the whole
 * construction is validated through the public AEAD interface.
 */
static void test_aead_vector(void)
{
    static const char *key_hex =
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
    static const char *nonce_hex = "070000004041424344454647";
    static const char *aad_hex = "50515253c0c1c2c3c4c5c6c7";
    static const char *plaintext =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    static const char *ciphertext_hex =
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116";
    static const char *tag_hex = "1ae10b594f09e26a7e902ecbd0600691";
    uint8_t key[32];
    uint8_t nonce[PIPESIX_AEAD_NONCE_LEN];
    uint8_t aad[12];
    uint8_t expected_ct[256];
    uint8_t expected_tag[PIPESIX_AEAD_TAG_LEN];
    uint8_t ct[256];
    uint8_t pt[256];
    uint8_t tag[PIPESIX_AEAD_TAG_LEN];
    uint8_t derived_nonce[PIPESIX_AEAD_NONCE_LEN];
    size_t len = strlen(plaintext);
    int ct_len;

    check(hex_decode(key_hex, key, sizeof(key)) == 32, "decode AEAD key");
    check(hex_decode(nonce_hex, nonce, sizeof(nonce)) == 12,
          "decode AEAD nonce");
    check(hex_decode(aad_hex, aad, sizeof(aad)) == 12, "decode AEAD AAD");
    check(hex_decode(tag_hex, expected_tag, sizeof(expected_tag)) == 16,
          "decode AEAD tag");

    ct_len = hex_decode(ciphertext_hex, expected_ct, sizeof(expected_ct));
    check(ct_len == (int)len, "AEAD ciphertext length");

    check(pipesix_aead_seal(key, nonce, aad, sizeof(aad),
                            (const uint8_t *)plaintext, len, ct, tag) == 0,
          "AEAD seal succeeds");
    check(memcmp(ct, expected_ct, len) == 0,
          "AEAD ciphertext RFC 8439 2.8.2");
    check(memcmp(tag, expected_tag, sizeof(tag)) == 0,
          "AEAD tag RFC 8439 2.8.2");

    check(pipesix_aead_open(key, nonce, aad, sizeof(aad), ct, len,
                            tag, pt) == 0,
          "AEAD open succeeds");
    check(memcmp(pt, plaintext, len) == 0, "AEAD round trip");

    /* Any flipped bit in the tag, AAD or ciphertext must be fatal. */
    tag[0] ^= 0x01u;
    check(pipesix_aead_open(key, nonce, aad, sizeof(aad), ct, len, tag, pt)
              == -1,
          "AEAD rejects a modified tag");
    tag[0] ^= 0x01u;

    ct[5] ^= 0x01u;
    check(pipesix_aead_open(key, nonce, aad, sizeof(aad), ct, len, tag, pt)
              == -1,
          "AEAD rejects modified ciphertext");
    ct[5] ^= 0x01u;

    aad[0] ^= 0x01u;
    check(pipesix_aead_open(key, nonce, aad, sizeof(aad), ct, len, tag, pt)
              == -1,
          "AEAD rejects modified AAD");
    aad[0] ^= 0x01u;

    /* The nonce must be derived from salt and sequence number. */
    pipesix_aead_nonce(derived_nonce, 0x07000000u, UINT64_C(0x4041424344454647));
    check(memcmp(derived_nonce, nonce, sizeof(nonce)) == 0,
          "nonce derived from salt and sequence");
}

static void test_key_derivation(void)
{
    uint8_t key[PIPESIX_KEY_LEN];
    uint8_t derived[PIPESIX_KEY_LEN];
    uint8_t expected[PIPESIX_KEY_LEN];
    char hex[PIPESIX_KEY_LEN * 2 + 1];
    size_t i;

    for (i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)i;
    }

    pipesix_hex_encode(key, sizeof(key), hex);
    check(pipesix_key_from_string(hex, derived) == 0, "hex secret accepted");
    check(memcmp(key, derived, sizeof(key)) == 0, "hex secret decoded exactly");

    check(pipesix_key_from_string("", derived) == -1, "empty secret rejected");

    pipesix_sha256_oneshot("passphrase", 10, expected);
    check(pipesix_key_from_string("passphrase", derived) == 0,
          "passphrase accepted");
    check(memcmp(expected, derived, sizeof(expected)) == 0,
          "passphrase hashed to a key");
}

static void test_frames(void)
{
    uint8_t key[PIPESIX_KEY_LEN];
    uint8_t other_key[PIPESIX_KEY_LEN];
    uint8_t payload[64];
    uint8_t frame[PIPESIX_MAX_FRAME];
    pipesix_frame_t parsed;
    size_t frame_len;
    size_t i;
    uint16_t flags;
    int rc;
    const uint32_t salt = 0xaabbccddu;
    const uint64_t seq = UINT64_C(0x1122334455667788);

    memset(key, 0x11, sizeof(key));
    memset(other_key, 0x22, sizeof(other_key));
    for (i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)i;
    }

    frame_len = pipesix_frame_build(frame, sizeof(frame), 0, salt, seq,
                                    payload, sizeof(payload), key);
    check(frame_len == PIPESIX_HEADER_SIZE + sizeof(payload) +
                            PIPESIX_AUTH_TAG_SIZE,
          "encrypted frame size");
    check(frame_len > 0, "encrypted frame built");

    /*
     * The payload on the wire must not equal the plaintext, otherwise
     * the frame is not actually encrypted.
     */
    check(memcmp(frame + PIPESIX_HEADER_SIZE, payload, sizeof(payload)) != 0,
          "payload is encrypted on the wire");

    check(pipesix_frame_peek(frame, frame_len, &flags) == PIPESIX_OK,
          "header peek succeeds");
    check((flags & PIPESIX_FLAG_AUTH) != 0, "peek reports authentication");

    rc = pipesix_frame_parse(frame, frame_len, &parsed, key);
    check(rc == PIPESIX_OK, "encrypted frame parsed");
    check(parsed.seq == seq, "sequence number preserved");
    check(parsed.salt == salt, "salt preserved");
    check(parsed.payload_len == sizeof(payload), "payload length preserved");
    check(memcmp(parsed.payload, payload, sizeof(payload)) == 0,
          "payload decrypted");
    check(parsed.authenticated == 1, "frame marked authenticated");

    /* A single flipped payload byte must fail authentication. */
    frame[PIPESIX_HEADER_SIZE] ^= 0x01u;
    check(pipesix_frame_parse(frame, frame_len, &parsed, key) ==
              PIPESIX_ERR_AUTH,
          "tampered payload rejected");
    frame[PIPESIX_HEADER_SIZE] ^= 0x01u;

    /* Tampering with the header (salt) must also fail. */
    frame[12] ^= 0x01u;
    check(pipesix_frame_parse(frame, frame_len, &parsed, key) ==
              PIPESIX_ERR_AUTH,
          "tampered header rejected");
    frame[12] ^= 0x01u;

    check(pipesix_frame_parse(frame, frame_len, &parsed, other_key) ==
              PIPESIX_ERR_AUTH,
          "wrong key rejected");

    check(pipesix_frame_parse(frame, frame_len, &parsed, NULL) ==
              PIPESIX_ERR_AUTH,
          "unverifiable encrypted frame rejected");

    check(pipesix_frame_parse(frame, frame_len - 1, &parsed, key) ==
              PIPESIX_ERR_LENGTH,
          "truncated frame rejected");

    /* Keepalive frames carry no payload. */
    frame_len = pipesix_frame_build(frame, sizeof(frame),
                                    PIPESIX_FLAG_KEEPALIVE, salt, 8,
                                    NULL, 0, key);
    check(frame_len == PIPESIX_HEADER_SIZE + PIPESIX_AUTH_TAG_SIZE,
          "keepalive frame size");
    check(pipesix_frame_parse(frame, frame_len, &parsed, key) == PIPESIX_OK,
          "keepalive parsed");
    check((parsed.flags & PIPESIX_FLAG_KEEPALIVE) != 0 &&
              parsed.payload_len == 0,
          "keepalive flag and empty payload");

    /* A keepalive with a payload is invalid. */
    check(pipesix_frame_build(frame, sizeof(frame), PIPESIX_FLAG_KEEPALIVE,
                              salt, 9, payload, 1, key) == 0,
          "keepalive with payload rejected");

    /* Handshake frames are plaintext and must never carry an AEAD tag. */
    frame_len = pipesix_frame_build(frame, sizeof(frame),
                                    PIPESIX_FLAG_HANDSHAKE_INIT, salt, 10,
                                    payload, 16, NULL);
    check(frame_len == PIPESIX_HEADER_SIZE + 16, "handshake frame is plaintext");
    check(pipesix_frame_build(frame, sizeof(frame),
                              PIPESIX_FLAG_HANDSHAKE_INIT, salt, 11,
                              payload, 16, key) == 0,
          "handshake frame cannot be AEAD protected");
    check(pipesix_frame_build(frame, sizeof(frame),
                              PIPESIX_FLAG_HANDSHAKE_NEEDED, salt, 12,
                              payload, 1, NULL) == 0,
          "handshake-needed frame must be empty");

    /* The shutdown notice is sealed like a data frame and carries nothing. */
    frame_len = pipesix_frame_build(frame, sizeof(frame),
                                    PIPESIX_FLAG_SERVER_CLOSING, salt, 13,
                                    NULL, 0, key);
    check(frame_len == PIPESIX_HEADER_SIZE + PIPESIX_AUTH_TAG_SIZE,
          "server-closing frame is sealed and empty");
    check(pipesix_frame_parse(frame, frame_len, &parsed, key) == PIPESIX_OK &&
              (parsed.flags & PIPESIX_FLAG_SERVER_CLOSING) != 0 &&
              parsed.payload_len == 0,
          "server-closing frame parsed");
    check(pipesix_frame_build(frame, sizeof(frame),
                              PIPESIX_FLAG_SERVER_CLOSING, salt, 14,
                              payload, 1, key) == 0,
          "server-closing frame must be empty");

    /* The client version frame is authenticated and bounded. */
    frame_len = pipesix_frame_build(frame, sizeof(frame),
                                    PIPESIX_FLAG_CLIENT_INFO, salt, 15,
                                    (const uint8_t *)"2.5.0", 5, key);
    check(frame_len == PIPESIX_HEADER_SIZE + 5u + PIPESIX_AUTH_TAG_SIZE,
          "client-info frame is sealed");
    check(pipesix_frame_parse(frame, frame_len, &parsed, key) == PIPESIX_OK &&
              (parsed.flags & PIPESIX_FLAG_CLIENT_INFO) != 0 &&
              parsed.payload_len == 5 &&
              memcmp(parsed.payload, "2.5.0", 5) == 0,
          "client-info frame parsed");
    check(pipesix_frame_build(frame, sizeof(frame), PIPESIX_FLAG_CLIENT_INFO,
                              salt, 16, payload, 0, key) == 0,
          "client-info with empty payload rejected");
    check(pipesix_frame_build(frame, sizeof(frame), PIPESIX_FLAG_CLIENT_INFO,
                              salt, 17, payload, PIPESIX_CLIENT_VERSION_MAX + 1,
                              key) == 0,
          "client-info over the version limit rejected");
    check(pipesix_frame_build(frame, sizeof(frame), PIPESIX_FLAG_CLIENT_INFO,
                              salt, 18, (const uint8_t *)"2.5.0", 5,
                              NULL) == 0,
          "client-info without a key rejected");
}

/*
 * INIT and RESPONSE payloads, including tamper detection.
 */
static void test_handshake_payloads(void)
{
    uint8_t psk[PIPESIX_KEY_LEN];
    uint8_t other_psk[PIPESIX_KEY_LEN];
    uint8_t cnonce[PIPESIX_HANDSHAKE_NONCE_LEN];
    uint8_t snonce[PIPESIX_HANDSHAKE_NONCE_LEN];
    uint8_t echoed[PIPESIX_HANDSHAKE_NONCE_LEN];
    uint8_t init[PIPESIX_HANDSHAKE_INIT_MAX];
    uint8_t resp[PIPESIX_HANDSHAKE_RESP_MAX];
    char id[CONFIG_MAX_CLIENT_ID];
    size_t len;
    size_t i;
    char long_id[CONFIG_MAX_CLIENT_ID + 1];

    memset(psk, 0x5a, sizeof(psk));
    memset(other_psk, 0xa5, sizeof(other_psk));
    for (i = 0; i < sizeof(cnonce); i++) {
        cnonce[i] = (uint8_t)(0x10 + i);
        snonce[i] = (uint8_t)(0x80 + i);
    }

    /* --- INIT --- */

    len = pipesix_handshake_init_build(init, sizeof(init), "alice", cnonce, psk);
    check(len == 1u + 5u + PIPESIX_HANDSHAKE_NONCE_LEN +
                  PIPESIX_HANDSHAKE_MAC_LEN,
          "INIT payload length");

    check(pipesix_handshake_init_peek(init, len, id, sizeof(id), NULL) ==
              PIPESIX_OK,
          "INIT peek succeeds");
    check(strcmp(id, "alice") == 0, "INIT carries the client id");

    check(pipesix_handshake_init_verify(init, len, psk) == PIPESIX_OK,
          "INIT verifies with the right PSK");
    check(pipesix_handshake_init_verify(init, len, other_psk) ==
              PIPESIX_ERR_AUTH,
          "INIT rejects the wrong PSK");

    /* A different client id must not authenticate. */
    init[1] = (uint8_t)'b';
    check(pipesix_handshake_init_verify(init, len, psk) == PIPESIX_ERR_AUTH,
          "INIT rejects a modified client id");
    init[1] = (uint8_t)'a';

    /* Nor may a modified nonce. */
    init[1 + 5] ^= 0x01u;
    check(pipesix_handshake_init_verify(init, len, psk) == PIPESIX_ERR_AUTH,
          "INIT rejects a modified nonce");
    init[1 + 5] ^= 0x01u;

    check(pipesix_handshake_init_verify(init, len - 1, psk) ==
              PIPESIX_ERR_LENGTH,
          "truncated INIT rejected");

    check(pipesix_handshake_init_build(init, sizeof(init), "", cnonce, psk) ==
              0,
          "empty client id rejected");
    memset(long_id, 'x', sizeof(long_id));
    long_id[sizeof(long_id) - 1] = '\0';
    check(pipesix_handshake_init_build(init, sizeof(init), long_id, cnonce,
                                       psk) == 0,
          "over-long client id rejected");

    /* --- RESPONSE --- */

    len = pipesix_handshake_resp_build(resp, sizeof(resp), cnonce, snonce, psk);
    check(len == 2u * PIPESIX_HANDSHAKE_NONCE_LEN +
                  PIPESIX_HANDSHAKE_MAC_LEN,
          "RESPONSE payload length");

    check(pipesix_handshake_resp_verify(resp, len, psk, echoed) == PIPESIX_OK,
          "RESPONSE verifies");
    check(memcmp(echoed, cnonce, sizeof(cnonce)) == 0,
          "RESPONSE echoes the client nonce");

    check(pipesix_handshake_resp_verify(resp, len, other_psk, echoed) ==
              PIPESIX_ERR_AUTH,
          "RESPONSE rejects the wrong PSK");

    resp[PIPESIX_HANDSHAKE_NONCE_LEN] ^= 0x01u;
    check(pipesix_handshake_resp_verify(resp, len, psk, echoed) ==
              PIPESIX_ERR_AUTH,
          "RESPONSE rejects a modified server nonce");
    resp[PIPESIX_HANDSHAKE_NONCE_LEN] ^= 0x01u;

    check(pipesix_handshake_resp_verify(resp, len - 1, psk, echoed) ==
              PIPESIX_ERR_LENGTH,
          "truncated RESPONSE rejected");
}

/*
 * Per-client key isolation: two clients never share a keystream, and
 * the two directions of one session are independent.
 */
static void test_session_isolation(void)
{
    uint8_t psk_a[PIPESIX_KEY_LEN];
    uint8_t psk_b[PIPESIX_KEY_LEN];
    uint8_t cnonce[PIPESIX_HANDSHAKE_NONCE_LEN];
    uint8_t snonce[PIPESIX_HANDSHAKE_NONCE_LEN];
    uint8_t cnonce2[PIPESIX_HANDSHAKE_NONCE_LEN];
    uint8_t a_c2s[PIPESIX_KEY_LEN];
    uint8_t a_s2c[PIPESIX_KEY_LEN];
    uint8_t a_c2s_again[PIPESIX_KEY_LEN];
    uint8_t b_c2s[PIPESIX_KEY_LEN];
    uint8_t b_s2c[PIPESIX_KEY_LEN];
    uint8_t c2s2[PIPESIX_KEY_LEN];
    uint8_t s2c2[PIPESIX_KEY_LEN];
    uint8_t payload[32];
    uint8_t frame[PIPESIX_MAX_FRAME];
    pipesix_frame_t parsed;
    size_t frame_len;

    memset(psk_a, 0x11, sizeof(psk_a));
    memset(psk_b, 0x22, sizeof(psk_b));
    memset(cnonce, 0x33, sizeof(cnonce));
    memset(snonce, 0x44, sizeof(snonce));
    memset(cnonce2, 0x35, sizeof(cnonce2));
    memset(payload, 0x77, sizeof(payload));

    pipesix_session_keys(psk_a, cnonce, snonce, a_c2s, a_s2c);
    pipesix_session_keys(psk_a, cnonce, snonce, a_c2s_again, b_s2c);
    pipesix_session_keys(psk_b, cnonce, snonce, b_c2s, b_s2c);
    pipesix_session_keys(psk_a, cnonce2, snonce, c2s2, s2c2);

    check(memcmp(a_c2s, a_c2s_again, sizeof(a_c2s)) == 0,
          "session keys are deterministic");
    check(memcmp(a_c2s, a_s2c, sizeof(a_c2s)) != 0,
          "the two directions use different keys");
    check(memcmp(a_c2s, b_c2s, sizeof(a_c2s)) != 0,
          "different PSKs produce different keys");
    check(memcmp(a_c2s, c2s2, sizeof(a_c2s)) != 0,
          "a different handshake produces a different key");
    check(memcmp(a_c2s, b_s2c, sizeof(a_c2s)) != 0,
          "client A key differs from client B reverse key");

    /* A frame sealed by client A must not open under any other key. */
    frame_len = pipesix_frame_build(frame, sizeof(frame), 0, 0x01020304u, 1,
                                    payload, sizeof(payload), a_c2s);
    check(frame_len > 0, "client A frame built");

    check(pipesix_frame_parse(frame, frame_len, &parsed, a_c2s) == PIPESIX_OK,
          "client A frame opens under its own key");

    frame_len = pipesix_frame_build(frame, sizeof(frame), 0, 0x01020304u, 1,
                                    payload, sizeof(payload), a_c2s);
    check(pipesix_frame_parse(frame, frame_len, &parsed, a_s2c) ==
              PIPESIX_ERR_AUTH,
          "the reverse key cannot open a client frame");

    frame_len = pipesix_frame_build(frame, sizeof(frame), 0, 0x01020304u, 1,
                                    payload, sizeof(payload), a_c2s);
    check(pipesix_frame_parse(frame, frame_len, &parsed, b_c2s) ==
              PIPESIX_ERR_AUTH,
          "client B cannot open client A's frame");

    /* Two clients using the same sequence and salt still differ. */
    {
        uint8_t frame_a[PIPESIX_MAX_FRAME];
        uint8_t frame_b[PIPESIX_MAX_FRAME];
        size_t len_a;
        size_t len_b;

        len_a = pipesix_frame_build(frame_a, sizeof(frame_a), 0, 7u, 7,
                                    payload, sizeof(payload), a_c2s);
        len_b = pipesix_frame_build(frame_b, sizeof(frame_b), 0, 7u, 7,
                                    payload, sizeof(payload), b_c2s);
        check(len_a == len_b && len_a > 0,
              "identical inputs produce the same frame length");
        check(memcmp(frame_a + PIPESIX_HEADER_SIZE,
                     frame_b + PIPESIX_HEADER_SIZE,
                     sizeof(payload)) != 0,
              "identical sequence numbers yield different ciphertext");
    }
}

static void test_ipv6_prefix_match(void)
{
    uint8_t prefix[16];
    uint8_t addr[16];

    check(parse_ipv6("fd00:dead:beef::", prefix) == 0, "parse /64 prefix");
    check(parse_ipv6("fd00:dead:beef::2", addr) == 0, "parse address in /64");
    check(ipv6_prefix_match(prefix, 64, addr) == 1,
          "/64 matches an address inside it");

    check(parse_ipv6("fd00:dead:beee::2", addr) == 0,
          "parse address outside /64");
    check(ipv6_prefix_match(prefix, 64, addr) == 0,
          "/64 rejects another range");

    check(parse_ipv6("fd00:dead:beef::2", prefix) == 0, "parse host prefix");
    check(parse_ipv6("fd00:dead:beef::2", addr) == 0, "parse host address");
    check(ipv6_prefix_match(prefix, 128, addr) == 1,
          "/128 matches itself");

    check(parse_ipv6("fd00:dead:beef::3", addr) == 0,
          "parse neighbouring host");
    check(ipv6_prefix_match(prefix, 128, addr) == 0,
          "/128 rejects another host");
    check(ipv6_prefix_match(prefix, 127, addr) == 1,
          "/127 covers two addresses");

    check(ipv6_prefix_match(prefix, 0, addr) == 1, "/0 matches everything");
    check(ipv6_prefix_match(prefix, 129, addr) == 0,
          "prefix length 129 rejected");
    check(ipv6_prefix_match(prefix, -1, addr) == 0,
          "negative prefix length rejected");

    /* Non-byte-aligned prefixes must compare the trailing bits. */
    check(parse_ipv6("fd00::", prefix) == 0, "parse /16 prefix");
    check(parse_ipv6("fd00:1::", addr) == 0, "parse address in /16");
    check(ipv6_prefix_match(prefix, 16, addr) == 1,
          "/16 matches its own range");
    check(parse_ipv6("fd01::", addr) == 0, "parse address outside /16");
    check(ipv6_prefix_match(prefix, 16, addr) == 0,
          "/16 rejects another range");
}

static void test_replay(void)
{
    pipesix_replay_t replay;

    pipesix_replay_reset(&replay);
    check(pipesix_replay_accept(&replay, 10) == 1, "accept first sequence");
    check(pipesix_replay_accept(&replay, 10) == 0, "reject duplicate");
    check(pipesix_replay_accept(&replay, 11) == 1, "accept next sequence");
    check(pipesix_replay_accept(&replay, 9) == 1, "accept reordered in-window");
    check(pipesix_replay_accept(&replay, 9) == 0, "reject reordered duplicate");
    check(pipesix_replay_accept(&replay, 200) == 1, "accept large jump");
    check(pipesix_replay_accept(&replay, 100) == 0, "reject outside window");
}

/*
 * Regression: a 32-bit sequence counter used to wrap to zero, after
 * which every following frame compared as "older" and was rejected,
 * silently blackholing the tunnel. The window now uses modular
 * arithmetic over 64 bits.
 */
static void test_replay_wrap(void)
{
    pipesix_replay_t replay;

    pipesix_replay_reset(&replay);
    check(pipesix_replay_accept(&replay, UINT64_C(0xFFFFFFFE)) == 1,
          "accept sequence before 32-bit boundary");
    check(pipesix_replay_accept(&replay, UINT64_C(0xFFFFFFFF)) == 1,
          "accept last 32-bit sequence");
    check(pipesix_replay_accept(&replay, UINT64_C(0x100000000)) == 1,
          "accept sequence past the 32-bit boundary");
    check(pipesix_replay_accept(&replay, UINT64_C(0x100000001)) == 1,
          "accept sequence after 32-bit wrap");

    pipesix_replay_reset(&replay);
    check(pipesix_replay_accept(&replay, UINT64_MAX - 1u) == 1,
          "accept sequence before 64-bit wrap");
    check(pipesix_replay_accept(&replay, UINT64_MAX) == 1,
          "accept last 64-bit sequence");
    check(pipesix_replay_accept(&replay, 0) == 1, "accept wrap to zero");
    check(pipesix_replay_accept(&replay, 0) == 0,
          "reject duplicate after wrap");
    check(pipesix_replay_accept(&replay, 1) == 1, "accept after wrap");
    check(pipesix_replay_accept(&replay, UINT64_MAX) == 0,
          "reject pre-wrap replay when outside the window");
}

static void test_ipv6_validation(void)
{
    uint8_t packet[IPV6_HEADER_LEN];

    memset(packet, 0, sizeof(packet));
    packet[0] = 0x60; /* version 6 */

    check(ipv6_validate_packet(packet, sizeof(packet)) == 0,
          "valid empty IPv6 packet accepted");
    check(ipv6_validate_packet(packet, sizeof(packet) - 1) == -1,
          "short IPv6 packet rejected");

    packet[4] = 0;
    packet[5] = 1; /* payload length 1, but no payload bytes */
    check(ipv6_validate_packet(packet, sizeof(packet)) == -1,
          "IPv6 length mismatch rejected");

    packet[4] = 0;
    packet[5] = 0;
    packet[0] = 0x40; /* version 4 */
    check(ipv6_validate_packet(packet, sizeof(packet)) == -1,
          "non-IPv6 payload rejected");
}

static int write_temp_file(const char *contents, char *path, size_t path_size)
{
    int fd;
    FILE *fp;

    snprintf(path, path_size, "/tmp/pipesix_test_XXXXXX");
    fd = mkstemp(path);
    if (fd < 0) {
        return -1;
    }

    fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        unlink(path);
        return -1;
    }

    fputs(contents, fp);
    fclose(fp);
    return 0;
}

static int write_file(const char *path, const char *contents)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL) {
        return -1;
    }

    fputs(contents, fp);
    fclose(fp);
    return 0;
}

static void test_config(void)
{
    static const char valid_config[] =
        "# pipesix test configuration\n"
        "mode = client\n"
        "tun_name = tun9\n"
        "tun_address = fd00::2/48\n"
        "tun_mtu = 1400\n"
        "remote_address = 198.51.100.9\n"
        "remote_port = 9999\n"
        "client_id = alice\n"
        "secret = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "keepalive = 15\n"
        "session_timeout = 90\n"
        "stats_interval = 30\n"
        "log_level = debug\n";
    static const char bad_port_config[] =
        "mode = client\n"
        "tun_address = fd00::2\n"
        "remote_address = 198.51.100.9\n"
        "remote_port = 999999\n";
    static const char bad_address_config[] =
        "mode = client\n"
        "tun_address = not-an-ipv6-address\n"
        "remote_address = 198.51.100.9\n";
    pipesix_config_t config;
    char path[64];

    check(write_temp_file(valid_config, path, sizeof(path)) == 0,
          "write valid config fixture");
    check(config_load(path, &config) == 0, "load valid config");
    unlink(path);

    check(strcmp(config.mode, "client") == 0, "mode parsed");
    check(strcmp(config.tun_name, "tun9") == 0, "tun_name parsed");
    check(strcmp(config.tun_address, "fd00::2") == 0, "address prefix split");
    check(config.tun_prefixlen == 48, "prefix length from address");
    check(config.tun_mtu == 1400, "MTU parsed");
    check(config.remote_port == 9999, "remote port parsed");
    check(config.keepalive == 15, "keepalive parsed");
    check(config.session_timeout == 90, "session timeout parsed");
    check(config.stats_interval == 30, "stats interval parsed");
    check(config.log_level == LOG_DEBUG, "log level parsed");
    check(strcmp(config.client_id, "alice") == 0, "client_id parsed");
    check(config_validate(&config) == 0, "valid config validates");

    check(write_temp_file(bad_port_config, path, sizeof(path)) == 0,
          "write bad port fixture");
    check(config_load(path, &config) != 0, "out-of-range port rejected");
    unlink(path);

    check(write_temp_file(bad_address_config, path, sizeof(path)) == 0,
          "write bad address fixture");
    check(config_load(path, &config) == 0, "bad address config loads");
    unlink(path);
    check(config_validate(&config) != 0, "invalid IPv6 address rejected");
}

static void test_config_credentials(void)
{
    static const char server_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
    static const char duplicate_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client = alice: cccccccccccccccccccccccccccccccc\n";
    static const char malformed_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice\n";
    static const char bad_id_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = al ice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char no_clients_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n";
    static const char client_without_id[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 198.51.100.9\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char client_without_secret[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 198.51.100.9\n"
        "client_id = alice\n";
    const pipesix_client_cred_t *cred;
    pipesix_config_t config;
    char path[64];

    check(write_temp_file(server_config, path, sizeof(path)) == 0,
          "write server credentials fixture");
    check(config_load(path, &config) == 0, "load server credentials");
    unlink(path);

    check(config.client_count == 2, "client entries parsed");
    check(strcmp(config.clients[0].id, "alice") == 0, "first client id");
    check(strcmp(config.clients[1].id, "bob") == 0, "second client id");
    check(config_validate(&config) == 0, "server credentials validate");

    cred = config_find_client(&config, "bob");
    check(cred != NULL, "credential lookup by id");
    check(cred != NULL && strcmp(cred->secret, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == 0,
          "credential lookup returns the right secret");
    check(config_find_client(&config, "carol") == NULL,
          "unknown client id is not found");

    check(write_temp_file(duplicate_config, path, sizeof(path)) == 0,
          "write duplicate credential fixture");
    check(config_load(path, &config) != 0, "duplicate client id rejected");
    unlink(path);

    check(write_temp_file(malformed_config, path, sizeof(path)) == 0,
          "write malformed credential fixture");
    check(config_load(path, &config) != 0, "credential without a secret rejected");
    unlink(path);

    check(write_temp_file(bad_id_config, path, sizeof(path)) == 0,
          "write bad client id fixture");
    check(config_load(path, &config) != 0, "client id with spaces rejected");
    unlink(path);

    check(write_temp_file(no_clients_config, path, sizeof(path)) == 0,
          "write server without clients fixture");
    check(config_load(path, &config) == 0, "server config without clients loads");
    unlink(path);
    check(config_validate(&config) != 0, "server without clients rejected");

    check(write_temp_file(client_without_id, path, sizeof(path)) == 0,
          "write client without id fixture");
    check(config_load(path, &config) == 0, "client config without id loads");
    unlink(path);
    check(config_validate(&config) != 0, "client without client_id rejected");

    check(write_temp_file(client_without_secret, path, sizeof(path)) == 0,
          "write client without secret fixture");
    check(config_load(path, &config) == 0, "client config without secret loads");
    unlink(path);
    check(config_validate(&config) != 0, "client without secret rejected");
}

static void test_strict_failover_and_quota_config(void)
{
    static const char server_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_quota = alice 100\n"
        "strict_source = on\n"
        "quota_action = throttle\n"
        "quota_grace = 128\n"
        "quota_throttle_kbps = 32\n";
    static const char client_config[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = relay-a.example, 2001:db8::5 , relay-b.example\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char too_many_endpoints[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = a1, a2, a3, a4, a5, a6, a7, a8, a9\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char bad_action[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "quota_action = block\n";
    static const char bad_strict[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "strict_source = maybe\n";
    pipesix_config_t config;
    char path[64];

    check(write_temp_file(server_config, path, sizeof(path)) == 0,
          "write strict/quota fixture");
    check(config_load(path, &config) == 0, "load strict/quota fixture");
    unlink(path);
    check(config.strict_source == 1, "strict_source parsed");
    check(config.quota_throttle == 1, "quota_action=throttle parsed");
    check(config.quota_grace_mib == 128u, "quota_grace parsed");
    check(config.quota_throttle_kbps == 32u, "quota_throttle_kbps parsed");
    check(config_validate(&config) == 0, "strict/quota config validates");

    check(write_temp_file(client_config, path, sizeof(path)) == 0,
          "write endpoint list fixture");
    check(config_load(path, &config) == 0, "load endpoint list fixture");
    unlink(path);
    check(config.remote_count == 3, "three endpoints parsed");
    check(strcmp(config.remote_endpoints[0], "relay-a.example") == 0,
          "first endpoint is trimmed");
    check(strcmp(config.remote_endpoints[1], "2001:db8::5") == 0,
          "middle endpoint is trimmed");
    check(strcmp(config.remote_endpoints[2], "relay-b.example") == 0,
          "last endpoint is trimmed");
    check(config_validate(&config) == 0, "endpoint list validates");

    check(write_temp_file(too_many_endpoints, path, sizeof(path)) == 0,
          "write too-many-endpoints fixture");
    check(config_load(path, &config) != 0, "too many endpoints rejected");
    unlink(path);

    check(write_temp_file(bad_action, path, sizeof(path)) == 0,
          "write bad quota action fixture");
    check(config_load(path, &config) != 0, "unknown quota_action rejected");
    unlink(path);

    check(write_temp_file(bad_strict, path, sizeof(path)) == 0,
          "write bad strict_source fixture");
    check(config_load(path, &config) != 0, "unknown strict_source value rejected");
    unlink(path);

    {
        static const char reloaded[] =
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "client_quota = alice 100\n"
            "strict_source = off\n"
            "quota_action = drop\n"
            "quota_grace = 16\n"
            "quota_throttle_kbps = 8\n";

        check(write_temp_file(server_config, path, sizeof(path)) == 0,
              "write server settings for reload");
        check(config_load(path, &config) == 0,
              "load server settings before reload");
        check(write_file(path, reloaded) == 0,
              "rewrite server settings for reload");
        check(config_reload_runtime(&config) == 0,
              "reload strict and quota settings");
        unlink(path);
        check(config.strict_source == 0, "reload clears strict_source");
        check(config.quota_throttle == 0, "reload changes quota_action");
        check(config.quota_grace_mib == 16u, "reload updates quota_grace");
        check(config.quota_throttle_kbps == 8u,
              "reload updates quota_throttle_kbps");
    }
}

static int overwrite_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");
    size_t len;

    if (fp == NULL) {
        return -1;
    }

    len = strlen(text);
    if (fwrite(text, 1, len, fp) != len) {
        fclose(fp);
        return -1;
    }

    fclose(fp);
    return 0;
}

static void test_client_routes(void)
{
    static const char routed_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice fd00:dead:beef::2/128\n"
        "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "client_route = bob fd00:dead:beef:1::/64\n";
    static const char bare_route_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice fd00:dead:beef::2\n";
    static const char unknown_client_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = carol fd00::1/128\n";
    static const char malformed_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice not-an-address/64\n";
    static const char bad_len_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice fd00::1/129\n";
    static const char zero_len_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice ::/0\n";
    static const char duplicate_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice fd00::1/128\n"
        "client_route = alice fd00::2/128\n";
    static const char clash_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "client_route = alice fd00:dead:beef::2/128\n"
        "client_route = bob fd00:dead:beef::2/128\n";
    const pipesix_client_cred_t *cred;
    pipesix_config_t config;
    uint8_t addr[16];
    char path[64];

    check(write_temp_file(routed_config, path, sizeof(path)) == 0,
          "write routed credentials fixture");
    check(config_load(path, &config) == 0, "load routed credentials");
    unlink(path);
    check(config_validate(&config) == 0, "routed credentials validate");

    cred = config_find_client(&config, "alice");
    check(cred != NULL && cred->prefix_len == 128, "host route parsed");
    check(parse_ipv6("fd00:dead:beef::2", addr) == 0,
          "parse routed host address");
    check(cred != NULL &&
              ipv6_prefix_match(cred->prefix, cred->prefix_len, addr) == 1,
          "host route matches its address");

    cred = config_find_client(&config, "bob");
    check(cred != NULL && cred->prefix_len == 64, "prefix route parsed");
    check(parse_ipv6("fd00:dead:beef:1::9", addr) == 0,
          "parse address inside the prefix");
    check(cred != NULL &&
              ipv6_prefix_match(cred->prefix, cred->prefix_len, addr) == 1,
          "prefix route matches an address inside it");
    check(parse_ipv6("fd00:dead:beef::2", addr) == 0,
          "parse address outside the prefix");
    check(cred != NULL &&
              ipv6_prefix_match(cred->prefix, cred->prefix_len, addr) == 0,
          "prefix route rejects a neighbouring prefix");

    check(write_temp_file(bare_route_config, path, sizeof(path)) == 0,
          "write bare route fixture");
    check(config_load(path, &config) == 0, "load bare route");
    unlink(path);
    cred = config_find_client(&config, "alice");
    check(cred != NULL && cred->prefix_len == 128,
          "bare address defaults to /128");

    check(write_temp_file(unknown_client_config, path, sizeof(path)) == 0,
          "write route for an unknown client fixture");
    check(config_load(path, &config) != 0,
          "route for an unknown client rejected");
    unlink(path);

    check(write_temp_file(malformed_config, path, sizeof(path)) == 0,
          "write malformed route fixture");
    check(config_load(path, &config) != 0, "malformed route prefix rejected");
    unlink(path);

    check(write_temp_file(bad_len_config, path, sizeof(path)) == 0,
          "write bad route length fixture");
    check(config_load(path, &config) != 0, "prefix length 129 rejected");
    unlink(path);

    check(write_temp_file(zero_len_config, path, sizeof(path)) == 0,
          "write /0 route fixture");
    check(config_load(path, &config) != 0,
          "default route to a single client rejected");
    unlink(path);

    check(write_temp_file(duplicate_config, path, sizeof(path)) == 0,
          "write duplicate route fixture");
    check(config_load(path, &config) != 0,
          "second route for the same client rejected");
    unlink(path);

    check(write_temp_file(clash_config, path, sizeof(path)) == 0,
          "write clashing route fixture");
    check(config_load(path, &config) == 0, "clashing routes load");
    unlink(path);
    check(config_validate(&config) != 0,
          "duplicate prefixes across clients rejected");
}

static void test_config_reload(void)
{
    static const char initial[] =
        "mode = client\n"
        "tun_address = fd00::5/64\n"
        "remote_address = 198.51.100.9\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "keepalive = 5\n"
        "peer_timeout = 30\n"
        "stats_interval = 60\n"
        "log_level = info\n";
    static const char updated[] =
        "mode = client\n"
        "tun_address = fd00::9/48\n"
        "remote_address = 198.51.100.77\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "keepalive = 99\n"
        "peer_timeout = 45\n"
        "stats_interval = 10\n"
        "log_level = debug\n";
    pipesix_config_t config;
    char path[64];

    check(write_temp_file(initial, path, sizeof(path)) == 0,
          "write reload fixture");
    check(config_load(path, &config) == 0, "load reload fixture");
    check(write_file(path, updated) == 0, "rewrite reload fixture");
    check(config_reload_runtime(&config) == 0, "reload runtime settings");
    unlink(path);

    check(config.keepalive == 99, "reload updates keepalive");
    check(config.peer_timeout == 45, "reload updates peer_timeout");
    check(config.stats_interval == 10, "reload updates stats_interval");
    check(config.log_level == LOG_DEBUG, "reload updates log_level");
    check(strcmp(config.tun_address, "fd00::5") == 0,
          "reload keeps tun settings");
    check(config.tun_prefixlen == 64, "reload keeps prefix length");
    check(strcmp(config.client_id, "alice") == 0,
          "reload keeps the client identity");
}

static void test_credential_rotation(void)
{
    static const char initial[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "keepalive = 20\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice fd00:dead:beef::2/128\n";
    static const char rotated[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "keepalive = 45\n"
        "client = alice: cccccccccccccccccccccccccccccccc\n"
        "client_route = alice fd00:dead:beef::9/128\n"
        "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
    const pipesix_client_cred_t *cred;
    pipesix_config_t config;
    uint8_t addr[16];
    char path[64];

    check(write_temp_file(initial, path, sizeof(path)) == 0,
          "write initial credential fixture");
    check(config_load(path, &config) == 0, "load initial credentials");
    check(config_reload_runtime(&config) == 0,
          "reload an unchanged configuration");
    cred = config_find_client(&config, "alice");
    check(cred != NULL &&
              strcmp(cred->secret, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0,
          "unchanged reload keeps the current key");

    /* Rewrite the same file, as an operator doing a rotation would. */
    check(overwrite_file(config.config_path, rotated) == 0,
          "rewrite the configuration for rotation");
    check(config_reload_runtime(&config) == 0, "reload rotated credentials");
    unlink(path);

    check(config.keepalive == 45, "reload applied the timing settings");
    check(config.client_count == 2, "reload adopted the new client count");

    cred = config_find_client(&config, "alice");
    check(cred != NULL &&
              strcmp(cred->secret, "cccccccccccccccccccccccccccccccc") == 0,
          "reload replaced the client's key");
    check(parse_ipv6("fd00:dead:beef::9", addr) == 0,
          "parse the rotated route");
    check(cred != NULL &&
              ipv6_prefix_match(cred->prefix, cred->prefix_len, addr) == 1,
          "reload applied the new return route");
    check(config_find_client(&config, "bob") != NULL,
          "reload added a new client");

    /* Removing a client from the file must remove it from the table. */
    check(write_temp_file(initial, path, sizeof(path)) == 0,
          "write the pre-rotation fixture again");
    check(overwrite_file(path, initial) == 0, "restore the initial file");
    check(config_load(path, &config) == 0, "reload the initial credentials");
    unlink(path);
    check(config_find_client(&config, "bob") == NULL,
          "a client absent from the file is gone after reload");
    check(config.client_count == 1, "reload adopted the smaller client count");
}

static void test_client_secret_rotation(void)
{
    static const char initial[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char changed[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = cccccccccccccccccccccccccccccccc\n";
    static const char renamed[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice2\n"
        "secret = cccccccccccccccccccccccccccccccc\n";
    static const char broken[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = \n";
    pipesix_config_t config;
    char path[64];

    check(write_temp_file(initial, path, sizeof(path)) == 0,
          "write client credential fixture");
    check(config_load(path, &config) == 0, "load client credentials");
    check(overwrite_file(config.config_path, changed) == 0,
          "rewrite the client key");
    check(config_reload_runtime(&config) == 0, "reload a client with a new key");
    check(strcmp(config.secret, "cccccccccccccccccccccccccccccccc") == 0,
          "a client adopts a rotated key on reload");

    check(overwrite_file(config.config_path, renamed) == 0,
          "rewrite the client id");
    check(config_reload_runtime(&config) == 0,
          "reload a client with a new id");
    check(strcmp(config.client_id, "alice2") == 0,
          "a client adopts a new id on reload");

    /* An unusable key must be rejected, leaving the current one in place. */
    check(overwrite_file(config.config_path, broken) == 0,
          "empty the client key");
    check(config_reload_runtime(&config) != 0,
          "a missing client key is rejected");
    check(strcmp(config.secret, "cccccccccccccccccccccccccccccccc") == 0,
          "a rejected reload keeps the working key");
    unlink(path);
}

/*
 * --rotate-all: every configured client gets a fresh key, written into
 * the file with comments and layout intact, and the result still loads.
 */
static void test_rotate_all_keys(void)
{
    static const char initial[] =
        "# rotation fixture: comments and spacing must survive\n"
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "\n"
        "client   = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice fd00:dead:beef::2/128\n"
        "client = bob:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
    static const char client_conf[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    char path[512];
    char client_path[512];
    char text[4096];
    char alice_key[CONFIG_MAX_SECRET];
    pipesix_config_t config;
    pipesix_config_t reloaded;
    const pipesix_client_cred_t *cred;
    FILE *fp;
    size_t got;

    check(write_temp_file(initial, path, sizeof(path)) == 0,
          "write the rotate-all fixture");
    check(config_load(path, &config) == 0, "load the rotate-all fixture");
    check(config.client_count == 2, "the fixture has two clients");

    check(config_rotate_all_keys(&config) == 0, "rotate every client key");
    check(strcmp(config.clients[0].secret,
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") != 0,
          "alice's key changed");
    check(strcmp(config.clients[1].secret,
                 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") != 0,
          "bob's key changed");
    check(strlen(config.clients[0].secret) == 64,
          "the rotated key is 64 characters");
    check(strspn(config.clients[0].secret, "0123456789abcdef") == 64,
          "the rotated key is hexadecimal");
    check(strcmp(config.clients[0].secret, config.clients[1].secret) != 0,
          "each client gets its own key");

    memcpy(alice_key, config.clients[0].secret, sizeof(alice_key));

    check(config_load(path, &reloaded) == 0, "the rewritten file still loads");
    cred = config_find_client(&reloaded, "alice");
    check(cred != NULL && strcmp(cred->secret, alice_key) == 0,
          "the file holds alice's new key");
    check(cred != NULL && cred->prefix_len == 128,
          "the rewrite kept alice's route");
    cred = config_find_client(&reloaded, "bob");
    check(cred != NULL &&
              strcmp(cred->secret, config.clients[1].secret) == 0,
          "the file holds bob's new key");

    fp = fopen(path, "r");
    check(fp != NULL, "reopen the rewritten file");
    if (fp != NULL) {
        got = fread(text, 1, sizeof(text) - 1, fp);
        fclose(fp);
        text[got] = '\0';

        check(strstr(text, "# rotation fixture") != NULL,
              "the rewrite kept the comment");
        check(strstr(text, "client   = alice: ") != NULL,
              "the rewrite kept the spacing around '='");
        check(strstr(text, "client = bob:") != NULL,
              "the rewrite kept the spacing around ':'");
        check(strstr(text, "client_route = alice fd00:dead:beef::2/128") != NULL,
              "the rewrite kept the client_route line");
    }

    /* A second rotation must not hand out a key again. */
    check(config_rotate_all_keys(&config) == 0, "rotate every key again");
    check(strcmp(config.clients[0].secret, alice_key) != 0,
          "the second rotation produced a different key");

    /* Only a server has a client table to rotate. */
    check(write_temp_file(client_conf, client_path, sizeof(client_path)) == 0,
          "write a client-mode fixture");
    check(config_load(client_path, &config) == 0, "load the client fixture");
    check(config_rotate_all_keys(&config) != 0,
          "rotate-all refuses a client configuration");

    unlink(client_path);
    unlink(path);
}

static void test_allow_client(void)
{
    static const char allowed_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "allow_client = 198.51.100.9, 2001:db8::3\n";
    static const char multi_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "allow_client = 192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, "
        "192.0.2.5, 192.0.2.6, 192.0.2.7, 2001:db8::9\n";
    static const char bad_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "allow_client = not-an-address\n";
    pipesix_config_t config;
    char path[64];

    check(write_temp_file(allowed_config, path, sizeof(path)) == 0,
          "write allow-list fixture");
    check(config_load(path, &config) == 0, "load allow-list fixture");
    unlink(path);

    check(config.allow_client_count == 2, "allow-list entry count");
    check(strcmp(config.allow_client[0], "198.51.100.9") == 0,
          "allow-list IPv4 entry");
    check(strcmp(config.allow_client[1], "2001:db8::3") == 0,
          "allow-list IPv6 entry");

    /* The list must grow past the original four-entry limit. */
    check(write_temp_file(multi_config, path, sizeof(path)) == 0,
          "write multi-client allow-list fixture");
    check(config_load(path, &config) == 0, "load multi-client allow-list");
    unlink(path);

    check(config.allow_client_count == 8, "allow-list supports many clients");
    check(strcmp(config.allow_client[7], "2001:db8::9") == 0,
          "last allow-list entry parsed");

    check(write_temp_file(bad_config, path, sizeof(path)) == 0,
          "write bad allow-list fixture");
    check(config_load(path, &config) != 0, "invalid allow-list rejected");
    unlink(path);
}

static void test_client_provisioning(void)
{
    static const char fixture[] =
        "# provisioning fixture\n"
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice fd00::2/128\n"
        "log_level = error\n";
    pipesix_config_t config;
    pipesix_config_t reloaded;
    const pipesix_client_cred_t *cred;
    char path[64];
    char secret[PIPESIX_KEY_LEN * 2 + 1];
    char contents[2048];
    FILE *fp;
    size_t len;

    check(write_temp_file(fixture, path, sizeof(path)) == 0,
          "write provisioning fixture");
    check(config_load(path, &config) == 0, "load provisioning fixture");
    check(config_validate(&config) == 0, "provisioning fixture validates");

    check(config_add_client(&config, "bob", "fd00::3/128", NULL, secret,
                            sizeof(secret)) == 0,
          "add-client rewrites the configuration");
    check(strlen(secret) == (size_t)PIPESIX_KEY_LEN * 2u,
          "add-client prints a 256-bit key");

    check(config_load(path, &reloaded) == 0, "reload provisioned file");
    check(reloaded.client_count == 2, "provisioned client is in the file");
    cred = config_find_client(&reloaded, "bob");
    check(cred != NULL, "provisioned client is found by id");
    check(cred != NULL && strcmp(cred->secret, secret) == 0,
          "printed key is the key in the file");
    check(cred != NULL && cred->prefix_len == 128,
          "provisioned client got its route");

    check(config_add_client(&reloaded, "bob", NULL, NULL, secret,
                            sizeof(secret)) != 0,
          "duplicate id is refused");
    check(config_add_client(&reloaded, "carol", "fd00::3/128", NULL, secret,
                            sizeof(secret)) != 0,
          "duplicate route is refused");
    check(config_add_client(&reloaded, "bad id", NULL, NULL, secret,
                            sizeof(secret)) != 0,
          "invalid client id is refused");

    {
        pipesix_client_policy_t limits;

        memset(&limits, 0, sizeof(limits));
        snprintf(limits.id, sizeof(limits.id), "%s", "dave");
        limits.rate_kbps = 50000;
        limits.quota_mib = 100;
        limits.warn_percent = 90;

        check(config_add_client(&reloaded, "dave", "fd00::4/128", &limits,
                                secret, sizeof(secret)) == 0,
              "add-client provisions limits in one step");
        check(config_load(path, &reloaded) == 0,
              "reload the provisioned limits");
        check(config_find_policy(&reloaded, "dave") != NULL &&
              config_find_policy(&reloaded, "dave")->rate_kbps == 50000u &&
              config_find_policy(&reloaded, "dave")->quota_mib == 100u &&
              config_find_policy(&reloaded, "dave")->warn_percent == 90u,
              "the provisioned limits are in the file");
        check(config_remove_client(&reloaded, "dave") == 0,
              "a limited client can be removed again");
    }

    check(config_remove_client(&reloaded, "bob") == 0,
          "remove-client rewrites the configuration");
    check(config_load(path, &reloaded) == 0, "reload after removal");
    check(reloaded.client_count == 1, "removed client is gone");
    check(config_find_client(&reloaded, "bob") == NULL,
          "removed client is no longer configured");
    check(config_remove_client(&reloaded, "bob") != 0,
          "removing an unknown client is refused");
    check(config_remove_client(&reloaded, "alice") != 0,
          "removing the last client is refused");

    fp = fopen(path, "r");
    len = (fp != NULL) ? fread(contents, 1, sizeof(contents) - 1, fp) : 0;
    if (fp != NULL) {
        fclose(fp);
    }
    contents[len] = '\0';
    check(strstr(contents, "bob") == NULL, "removal left no line behind");
    check(strstr(contents, "# provisioning fixture") != NULL,
          "comments survive a rewrite");

    unlink(path);
}

/*
 * Prefix delegation: the pool is parsed and validated, allocation skips
 * explicit routes and the relay's own prefix, and --add-client can write
 * the result as an ordinary client_route.
 */
static void test_prefix_delegation(void)
{
    static const char fixture[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client_prefix_pool = 2a01:d0:aa:100::/56\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice 2a01:d0:aa:100::/64\n";
    static const char tun_in_pool[] =
        "mode = server\n"
        "tun_address = 2a01:d0:aa:100::1/64\n"
        "client_prefix_pool = 2a01:d0:aa:100::/56\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char host_inside_block[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client_prefix_pool = 2a01:d0:aa:100::/56\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice 2a01:d0:aa:102::5/128\n";
    static const char exhausted[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client_prefix_pool = 2a01:d0:aa:100::/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_route = alice 2a01:d0:aa:100::/64\n";
    static const char bad_host_bits[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client_prefix_pool = 2a01:d0:aa:100::1/56\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char bad_too_long[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client_prefix_pool = 2a01:d0:aa:100::/65\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char bad_no_slash[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client_prefix_pool = 2a01:d0:aa:100::\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char bad_unspecified[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client_prefix_pool = ::/48\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    static const char bad_client_mode[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_prefix_pool = 2a01:d0:aa:100::/56\n";
    pipesix_config_t config;
    pipesix_config_t reloaded;
    const pipesix_client_cred_t *cred;
    char path[64];
    char route[CONFIG_MAX_ADDRESS];
    char secret[PIPESIX_KEY_LEN * 2 + 1];
    uint8_t prefix[16];
    uint8_t expected[16];

    check(write_temp_file(fixture, path, sizeof(path)) == 0,
          "write the delegation fixture");
    check(config_load(path, &config) == 0, "load the delegation fixture");
    check(config_validate(&config) == 0, "the delegation fixture validates");
    check(config.prefix_pool_len == 56, "the pool prefix length is parsed");
    check(config_delegate_prefix(&config, prefix) == 0,
          "a free /64 is delegated");
    check(config_format_prefix(prefix, 64, route, sizeof(route)) == 0,
          "the delegated prefix formats");
    check(strcmp(route, "2a01:d0:aa:101::/64") == 0,
          "allocation skips the prefix alice already routes");

    check(config_add_client(&config, "bob", route, NULL, secret,
                            sizeof(secret)) == 0,
          "add-client accepts the delegated route");
    check(config_load(path, &reloaded) == 0, "reload after delegation");
    cred = config_find_client(&reloaded, "bob");
    check(cred != NULL && cred->prefix_len == 64,
          "the delegated prefix is a /64 route");
    check(cred != NULL &&
              inet_pton(AF_INET6, "2a01:d0:aa:101::", expected) == 1 &&
              memcmp(cred->prefix, expected, sizeof(expected)) == 0,
          "the delegated prefix is in the file");
    check(config_delegate_prefix(&reloaded, prefix) == 0 &&
              config_format_prefix(prefix, 64, route, sizeof(route)) == 0 &&
              strcmp(route, "2a01:d0:aa:102::/64") == 0,
          "the next allocation moves on");

    unlink(path);
    check(write_temp_file(host_inside_block, path, sizeof(path)) == 0,
          "write the host-route fixture");
    check(config_load(path, &config) == 0, "load the host-route fixture");
    check(config_delegate_prefix(&config, prefix) == 0 &&
              config_format_prefix(prefix, 64, route, sizeof(route)) == 0 &&
              strcmp(route, "2a01:d0:aa:100::/64") == 0,
          "a free block before the conflict is still used");

    unlink(path);
    check(write_temp_file(tun_in_pool, path, sizeof(path)) == 0,
          "write the tun-in-pool fixture");
    check(config_load(path, &config) == 0, "load the tun-in-pool fixture");
    check(config_delegate_prefix(&config, prefix) == 0 &&
              config_format_prefix(prefix, 64, route, sizeof(route)) == 0 &&
              strcmp(route, "2a01:d0:aa:101::/64") == 0,
          "the relay's own /64 is skipped");

    /*
     * The relay plus 63 client routes can block the first 64 blocks; a
     * larger pool must still yield block 64 instead of claiming to be
     * full.
     */
    {
        pipesix_config_t wide;
        uint8_t wide_prefix[16];
        int i;

        memset(&wide, 0, sizeof(wide));
        check(inet_pton(AF_INET6, "2a01:d0:aa:100::", wide.prefix_pool) == 1,
              "parse the wide pool");
        wide.prefix_pool_len = 56;
        snprintf(wide.tun_address, sizeof(wide.tun_address), "%s",
                 "2a01:d0:aa:100::1");
        wide.tun_prefixlen = 64;
        for (i = 1; i <= 63; i++) {
            memcpy(wide.clients[wide.client_count].prefix,
                   wide.prefix_pool, 16);
            wide.clients[wide.client_count].prefix[7] =
                (uint8_t)(wide.clients[wide.client_count].prefix[7] +
                          (uint8_t)i);
            wide.clients[wide.client_count].prefix_len = 64;
            snprintf(wide.clients[wide.client_count].id,
                     sizeof(wide.clients[0].id), "c%d", i);
            wide.client_count++;
        }

        check(config_delegate_prefix(&wide, wide_prefix) == 0 &&
                  config_format_prefix(wide_prefix, 64, route,
                                       sizeof(route)) == 0 &&
                  strcmp(route, "2a01:d0:aa:140::/64") == 0,
              "the allocator looks past a full first table of blocks");
    }

    unlink(path);
    check(write_temp_file(exhausted, path, sizeof(path)) == 0,
          "write the exhausted-pool fixture");
    check(config_load(path, &config) == 0, "load the exhausted-pool fixture");
    check(config_delegate_prefix(&config, prefix) != 0,
          "a full pool delegates nothing");

    unlink(path);
    check(write_temp_file(bad_host_bits, path, sizeof(path)) == 0,
          "write the host-bits fixture");
    check(config_load(path, &config) != 0,
          "a pool with host bits is rejected");

    check(write_temp_file(bad_too_long, path, sizeof(path)) == 0,
          "write the long-prefix fixture");
    check(config_load(path, &config) != 0,
          "a pool longer than /64 is rejected");

    check(write_temp_file(bad_no_slash, path, sizeof(path)) == 0,
          "write the no-slash fixture");
    check(config_load(path, &config) != 0,
          "a pool without a length is rejected");

    check(write_temp_file(bad_unspecified, path, sizeof(path)) == 0,
          "write the unspecified-pool fixture");
    check(config_load(path, &config) != 0, "an unspecified pool is rejected");

    check(write_temp_file(bad_client_mode, path, sizeof(path)) == 0,
          "write the client-mode pool fixture");
    {
        int rejected = config_load(path, &config) != 0;

        if (!rejected) {
            rejected = config_validate(&config) != 0;
        }
        check(rejected, "a client configuration rejects a delegation pool");
    }

    unlink(path);
}

static void test_quota_state_frames(void)
{
    uint8_t key[PIPESIX_KEY_LEN];
    uint8_t payload[PIPESIX_QUOTA_STATE_LEN];
    uint8_t frame[256];
    pipesix_quota_state_t in;
    pipesix_quota_state_t out;
    pipesix_frame_t parsed;
    size_t payload_len;
    size_t frame_len;

    memset(key, 0x5a, sizeof(key));
    memset(&in, 0, sizeof(in));
    in.limit_bytes = 10485760u;
    in.used_bytes = 123456u;
    in.period_start = 1793491200;
    in.period_end = 1796083200;

    payload_len = pipesix_quota_state_encode(payload, sizeof(payload), &in);
    check(payload_len == PIPESIX_QUOTA_STATE_LEN,
          "quota state encodes to 32 bytes");
    check(pipesix_quota_state_encode(payload, 31, &in) == 0,
          "a short quota state buffer is refused");

    frame_len = pipesix_frame_build(frame, sizeof(frame),
                                    PIPESIX_FLAG_QUOTA_STATE, 7, 42,
                                    payload, payload_len, key);
    check(frame_len > 0, "a quota state frame builds");
    check(pipesix_frame_parse(frame, frame_len, &parsed, key) == PIPESIX_OK,
          "a quota state frame parses with the session key");
    check((parsed.flags & PIPESIX_FLAG_QUOTA_STATE) != 0 &&
              parsed.payload_len == PIPESIX_QUOTA_STATE_LEN,
          "the quota state payload survives the frame");
    check(pipesix_quota_state_decode(parsed.payload, parsed.payload_len,
                                     &out) == PIPESIX_OK,
          "the quota state decodes");
    check(out.limit_bytes == in.limit_bytes &&
              out.used_bytes == in.used_bytes &&
              out.period_start == in.period_start &&
              out.period_end == in.period_end,
          "the quota state round-trips");

    check(pipesix_frame_build(frame, sizeof(frame),
                              PIPESIX_FLAG_QUOTA_STATE, 7, 43,
                              payload, 31, key) == 0,
          "a quota state frame with a short payload is refused");
    check(pipesix_quota_state_decode(payload, 31, &out) == PIPESIX_ERR_LENGTH,
          "a short quota state payload fails to decode");

    frame_len = pipesix_frame_build(frame, sizeof(frame),
                                    PIPESIX_FLAG_QUOTA_REQUEST, 7, 44,
                                    NULL, 0, key);
    check(frame_len > 0, "a quota request frame builds");
    check(pipesix_frame_parse(frame, frame_len, &parsed, key) == PIPESIX_OK &&
              (parsed.flags & PIPESIX_FLAG_QUOTA_REQUEST) != 0,
          "a quota request parses");
    check(pipesix_frame_build(frame, sizeof(frame),
                              PIPESIX_FLAG_QUOTA_REQUEST, 7, 45,
                              payload, 1, key) == 0,
          "a quota request with a payload is refused");
}

static void test_usage_history(void)
{
    char path[64];
    char date[16];
    policy_usage_t usage[2];
    policy_history_t rows[4];
    int count = -1;
    int total = -1;
    int period = 2026 * 12 + 10;
    FILE *fp;

    snprintf(path, sizeof(path), "/tmp/pipesix_history_%ld",
             (long)getpid());
    unlink(path);

    memset(usage, 0, sizeof(usage));
    snprintf(usage[0].id, sizeof(usage[0].id), "%s", "alice");
    usage[0].period = period;
    usage[0].used = 111u;
    snprintf(usage[1].id, sizeof(usage[1].id), "%s", "bob");
    usage[1].period = period;
    usage[1].used = 222u;

    check(policy_history_append(path, 1, usage, 2) == 0,
          "completed periods append to the history");
    check(policy_history_load(path, rows, 4, &count, &total) == 0 &&
              count == 2 && total == 2,
          "the history loads both rows");
    check(strcmp(rows[0].id, "alice") == 0 && rows[0].monthly &&
              rows[0].used == 111u,
          "a history row keeps its client and usage");
    check(rows[0].start_unix == (int64_t)policy_period_start(period, 1) &&
              rows[0].end_unix == (int64_t)policy_period_end(period, 1),
          "a history row carries the period bounds");
    check(policy_format_date((time_t)rows[0].start_unix, date,
                             sizeof(date)) == 0 &&
              strcmp(date, "2026-11-01") == 0,
          "period bounds format as UTC dates");
    check(policy_format_date((time_t)1794700800, date, sizeof(date)) == 0 &&
              strcmp(date, "2026-11-15") == 0,
          "a known timestamp formats as a UTC date");

    usage[0].period = 20772;
    usage[0].used = 333u;
    check(policy_history_append(path, 0, usage, 1) == 0,
          "a daily period appends next to the monthly ones");
    check(policy_history_load(path, rows, 4, &count, &total) == 0 &&
              count == 3 && total == 3,
          "the history keeps every appended period");
    check(rows[2].monthly == 0 && rows[2].used == 333u,
          "the daily row keeps its kind and usage");

    fp = fopen(path, "a");
    check(fp != NULL, "open the history to corrupt a line");
    if (fp != NULL) {
        fputs("not,a,history,row\n", fp);
        fclose(fp);
    }
    check(policy_history_load(path, rows, 4, &count, &total) == 0 &&
              count == 3 && total == 3,
          "a malformed history line is skipped");

    unlink(path);
    check(policy_history_load(path, rows, 4, &count, &total) == 0 &&
              count == 0 && total == 0,
          "a missing history file is not an error");
}

static void test_config_sources_and_acl(void)
{
    char dir[] = "/tmp/pipesix_src_XXXXXX";
    char main_path[128];
    char inc_path[128];
    char key_path[128];
    char conf[2048];
    pipesix_config_t config;
    const pipesix_client_cred_t *cred;

    if (mkdtemp(dir) == NULL) {
        check(0, "create the config sources fixture directory");
        return;
    }

    snprintf(main_path, sizeof(main_path), "%s/main.conf", dir);
    snprintf(inc_path, sizeof(inc_path), "%s/clients.conf", dir);
    snprintf(key_path, sizeof(key_path), "%s/client.secret", dir);

    check(write_file(inc_path,
                     "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
                     "client_route = bob fd00:2::/64\n") == 0,
          "write the included credential file");
    check(write_file(key_path,
                     "cccccccccccccccccccccccccccccccc\n") == 0,
          "write the client secret file");
    chmod(key_path, 0600);

    snprintf(conf, sizeof(conf),
             "mode = server\n"
             "tun_address = fd00::1/64\n"
             "include = %s\n"
             "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
             "client_route = alice fd00:1::/64\n",
             inc_path);
    check(write_file(main_path, conf) == 0,
          "write the included server configuration");
    check(config_load(main_path, &config) == 0,
          "load a configuration with an include");
    check(config.client_count == 2 &&
              config_find_client(&config, "bob") != NULL,
          "an include contributes credentials");
    check(config_validate(&config) == 0,
          "the included server configuration validates");

    snprintf(conf, sizeof(conf),
             "mode = client\n"
             "tun_address = fd00::2/64\n"
             "remote_address = 203.0.113.1\n"
             "client_id = alice\n"
             "secret_file = %s\n",
             key_path);
    check(write_file(main_path, conf) == 0,
          "write the secret-file client configuration");
    check(config_load(main_path, &config) == 0,
          "load a client secret from a file");
    check(strcmp(config.secret, "cccccccccccccccccccccccccccccccc") == 0,
          "secret_file supplies the pre-shared key");

    unlink(key_path);
    check(config_load(main_path, &config) != 0,
          "a missing secret_file is rejected");

    snprintf(conf, sizeof(conf),
             "mode = server\n"
             "tun_address = fd00::1/64\n"
             "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
             "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
             "client_route = alice fd00:1::/64\n"
             "client_route = bob fd00:2::/64\n"
             "client_allow = alice 2001:db8:100::/48\n"
             "client_deny = alice 2001:db8:100:dead::/48\n"
             "client_isolation = on\n");
    check(write_file(main_path, conf) == 0, "write the ACL configuration");
    check(config_load(main_path, &config) == 0,
          "load per-client ACLs and isolation");
    cred = config_find_client(&config, "alice");
    check(cred != NULL && cred->allow_count == 1 && cred->deny_count == 1,
          "client_allow and client_deny are parsed");
    check(config.client_isolation == 1, "client_isolation is parsed");
    check(config_validate(&config) == 0, "the ACL configuration validates");

    snprintf(conf, sizeof(conf),
             "mode = server\n"
             "tun_address = fd00::1/64\n"
             "quota_period = weekly\n"
             "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
    check(write_file(main_path, conf) == 0, "write the weekly period");
    check(config_load(main_path, &config) == 0 && config.quota_period == 2,
          "a weekly quota period is parsed");

    snprintf(conf, sizeof(conf),
             "mode = server\n"
             "tun_address = fd00::1/64\n"
             "quota_period = custom\n"
             "quota_period_days = 14\n"
             "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
    check(write_file(main_path, conf) == 0, "write the custom period");
    check(config_load(main_path, &config) == 0 &&
              config.quota_period == -14 && config.quota_period_days == 14,
          "a custom quota period resolves to its day count");

    unlink(main_path);
    unlink(inc_path);
    rmdir(dir);
}

static void test_usage_history_config(void)
{
    static const char server_conf[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "usage_history = /tmp/pipesix-usage.csv\n";
    static const char client_conf[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "usage_history = /tmp/pipesix-usage.csv\n";
    pipesix_config_t config;
    char path[64];

    check(write_temp_file(server_conf, path, sizeof(path)) == 0,
          "write the usage history configuration");
    check(config_load(path, &config) == 0,
          "load the usage history configuration");
    check(strcmp(config.usage_history, "/tmp/pipesix-usage.csv") == 0,
          "the usage history path is parsed");
    check(config_validate(&config) == 0,
          "a server may configure a usage history");
    unlink(path);

    check(write_temp_file(client_conf, path, sizeof(path)) == 0,
          "write a client usage-history fixture");
    {
        int rejected = config_load(path, &config) != 0;

        if (!rejected) {
            rejected = config_validate(&config) != 0;
        }
        check(rejected, "a client rejects a usage history");
    }
    unlink(path);
}

static void test_stats_json(void)
{
    pipesix_stats_t stats;
    char json[512];

    stats_init(&stats);
    stats_add_tx(&stats, 300);
    stats_add_rx(&stats, 120);
    stats_add_dropped(&stats);
    stats_add_invalid(&stats);
    stats_add_auth_failure(&stats);
    stats_add_replayed(&stats);
    stats_add_error(&stats);

    stats_format_json(&stats, "server", json, sizeof(json));

    check(json[0] == '{' && json[strlen(json) - 1] == '}',
          "stats JSON is an object");
    check(strstr(json, "\"role\":\"server\"") != NULL,
          "stats JSON carries the role");
    check(strstr(json, "\"tx_packets\":1") != NULL,
          "stats JSON counts transmitted packets");
    check(strstr(json, "\"tx_bytes\":300") != NULL,
          "stats JSON counts transmitted bytes");
    check(strstr(json, "\"rx_bytes\":120") != NULL,
          "stats JSON counts received bytes");
    check(strstr(json, "\"dropped\":1") != NULL,
          "stats JSON counts drops");
    check(strstr(json, "\"auth_failures\":1") != NULL,
          "stats JSON counts authentication failures");
    check(strstr(json, "\"last_rx_unix\":") != NULL,
          "stats JSON carries the receive timestamp");
}

/*
 * One's-complement sum used to verify the ICMPv6 checksum independently
 * of the builder: over the pseudo-header and the message, a correct
 * checksum folds to 0xFFFF.
 */
static uint32_t sum_words(uint32_t sum, const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0; i + 1 < len; i += 2) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1];
    }
    if (i < len) {
        sum += (uint32_t)data[i] << 8;
    }

    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }

    return sum;
}

static void test_packet_too_big(void)
{
    uint8_t src[16];
    uint8_t dst[16];
    uint8_t frame[1280];
    uint8_t original[1500];
    uint8_t pseudo[40];
    uint32_t mtu_field;
    size_t total;
    uint32_t sum;

    memset(original, 0, sizeof(original));
    original[0] = 0x60;
    original[4] = 0x05;
    original[5] = 0xB4;

    check(parse_ipv6("2a01:d0:a33f::1", src) == 0, "parse PTB source");
    check(parse_ipv6("2a01:d0:a33f::3", dst) == 0, "parse PTB destination");

    total = ipv6_build_packet_too_big(frame, sizeof(frame), src, dst, 1400,
                                      original, sizeof(original));
    check(total == 1280, "PTB is capped at the minimum IPv6 MTU");
    check(frame[0] == 0x60, "PTB carries an IPv6 header");
    check(frame[6] == IPV6_NEXT_ICMPV6, "PTB next header is ICMPv6");
    check(frame[40] == ICMPV6_TYPE_PACKET_TOO_BIG, "PTB type is 2");
    check(frame[41] == 0, "PTB code is 0");

    memcpy(&mtu_field, &frame[44], sizeof(mtu_field));
    check(ntohl(mtu_field) == 1400, "PTB carries the relay MTU");

    check(memcmp(&frame[48], original, 1280 - 48) == 0,
          "PTB quotes the offending packet");

    /* Verify the checksum the way a receiver would. */
    memcpy(pseudo, src, 16);
    memcpy(pseudo + 16, dst, 16);
    pseudo[32] = 0;
    pseudo[33] = 0;
    pseudo[34] = (uint8_t)((total - IPV6_HEADER_LEN) >> 8);
    pseudo[35] = (uint8_t)((total - IPV6_HEADER_LEN) & 0xFFu);
    pseudo[36] = 0;
    pseudo[37] = 0;
    pseudo[38] = 0;
    pseudo[39] = IPV6_NEXT_ICMPV6;
    sum = sum_words(0, pseudo, sizeof(pseudo));
    sum = sum_words(sum, frame + IPV6_HEADER_LEN, total - IPV6_HEADER_LEN);
    check(sum == 0xFFFFu, "PTB checksum verifies");

    total = ipv6_build_packet_too_big(frame, sizeof(frame), src, dst, 1400,
                                      original, 100);
    check(total == 40 + 8 + 100, "PTB quotes a short packet whole");

    check(ipv6_build_packet_too_big(frame, 64, src, dst, 1400, original,
                                    sizeof(original)) == 0,
          "PTB refuses a buffer that is too small");
}

/*
 * The Prometheus body is what a scraper parses, so check the wire shape
 * rather than the exact formatting: a TYPE line per metric, the mode
 * label, and values that match the counters.
 */
static void test_stats_prometheus(void)
{
    pipesix_stats_t stats;
    char body[16384];

    stats_init(&stats);
    stats_add_tx(&stats, 100);
    stats_add_rx(&stats, 40);
    stats_add_dropped(&stats);
    stats_add_throttled(&stats);
    stats_add_handshake(&stats);
    stats_add_handshake_failure(&stats);
    stats_add_rekey(&stats);

    check(stats_format_prometheus(&stats, "server", body, sizeof(body)) == 0,
          "prometheus body formats");
    check(strstr(body, "# TYPE pipesix_tx_packets_total counter") != NULL,
          "prometheus metrics carry TYPE lines");
    check(strstr(body, "pipesix_tx_packets_total{mode=\"server\"} 1") != NULL,
          "prometheus reports one transmitted packet");
    check(strstr(body, "pipesix_tx_bytes_total{mode=\"server\"} 100") != NULL,
          "prometheus reports transmitted bytes");
    check(strstr(body, "pipesix_rx_bytes_total{mode=\"server\"} 40") != NULL,
          "prometheus reports received bytes");
    check(strstr(body, "pipesix_dropped_total{mode=\"server\"} 1") != NULL,
          "prometheus reports dropped packets");
    check(strstr(body, "pipesix_throttled_total{mode=\"server\"} 1") !=
              NULL,
          "prometheus reports throttled packets");
    check(strstr(body, "pipesix_handshakes_total{mode=\"server\"} 1") != NULL,
          "prometheus reports completed handshakes");
    check(strstr(body,
                 "pipesix_handshake_failures_total{mode=\"server\"} 1") !=
              NULL,
          "prometheus reports failed handshakes");
    check(strstr(body, "pipesix_rekeys_total{mode=\"server\"} 1") != NULL,
          "prometheus reports rekeys");
    check(strstr(body, "pipesix_last_handshake_timestamp_seconds{mode=\""
                       "server\"} ") != NULL,
          "prometheus reports the last handshake as a timestamp");
    check(strstr(body, "pipesix_last_handshake_timestamp_seconds{mode=\""
                       "server\"} 0\n") == NULL,
          "a completed handshake gives a non-zero timestamp");
    check(strstr(body,
                 "pipesix_last_rx_timestamp_seconds{mode=\"server\"} ") !=
              NULL,
          "prometheus reports last_rx as a timestamp");
    check(body[0] != '\0' && body[strlen(body) - 1] == '\n',
          "prometheus body ends with a newline");
    check(strstr(body, "pipesix_packet_size_bytes_bucket{mode=\"server\","
                       "direction=\"tx\",le=\"128\"} 1") != NULL,
          "prometheus exports the tx packet-size histogram");
    check(strstr(body, "pipesix_packet_size_bytes_bucket{mode=\"server\","
                       "direction=\"rx\",le=\"+Inf\"} 1") != NULL,
          "prometheus exports the rx packet-size histogram");
    check(strstr(body, "pipesix_packet_size_bytes_sum{mode=\"server\","
                       "direction=\"tx\"} 100") != NULL,
          "prometheus packet-size histogram sum matches bytes");

    stats_add_handshake_latency(&stats, 12);
    check(stats_format_prometheus(&stats, "server", body, sizeof(body)) == 0,
          "prometheus body with handshake latency formats");
    check(strstr(body, "pipesix_handshake_latency_seconds_count{mode=\""
                       "server\"} 1") != NULL,
          "prometheus counts handshake latency samples");
    check(strstr(body, "pipesix_handshake_latency_seconds_bucket{mode=\""
                       "server\",le=\"0.025\"} 1") != NULL,
          "prometheus buckets handshake latency");

    check(stats_format_prometheus(&stats, "client", body, 16) != 0,
          "prometheus formatting reports a buffer that is too small");
}

static void test_client_netconf_config(void)
{
    static const char client_conf[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "route_auto = on\n"
        "route_include = 2001:db8:1::/48, fd00::1\n"
        "dns_auto = on\n"
        "dns_servers = 2001:db8::53, 2001:db8::54\n";
    static const char bad_prefix_conf[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "route_auto = on\n"
        "route_include = not-a-prefix\n";
    static const char missing_dns_conf[] =
        "mode = client\n"
        "tun_address = fd00::2/64\n"
        "remote_address = 203.0.113.1\n"
        "client_id = alice\n"
        "secret = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "dns_auto = on\n";
    static const char server_conf[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "route_auto = on\n";
    pipesix_config_t config;
    char path[64];
    char prefixes[NETCONF_MAX_PREFIXES][NETCONF_PREFIX_LEN];
    int count = 0;

    check(netconf_parse_prefix_list("2001:db8:1::/48, fd00::1", prefixes,
                                    NETCONF_MAX_PREFIXES, &count) == 0 &&
              count == 2 &&
              strcmp(prefixes[0], "2001:db8:1::/48") == 0 &&
              strcmp(prefixes[1], "fd00::1/128") == 0,
          "netconf parses IPv6 prefixes and defaults a bare address to /128");
    check(netconf_parse_prefix_list("2001:db8::/129", prefixes,
                                    NETCONF_MAX_PREFIXES, &count) != 0,
          "netconf rejects an out-of-range prefix length");

    check(write_temp_file(client_conf, path, sizeof(path)) == 0,
          "write client route/DNS fixture");
    check(config_load(path, &config) == 0 &&
              config_validate(&config) == 0,
          "client route/DNS automation configuration validates");
    unlink(path);
    check(config.route_auto == 1 && config.dns_auto == 1,
          "client route/DNS switches are parsed");
    check(strcmp(config.route_include, "2001:db8:1::/48, fd00::1") == 0,
          "client route_include is parsed");

    check(write_temp_file(bad_prefix_conf, path, sizeof(path)) == 0,
          "write bad prefix fixture");
    check(config_load(path, &config) == 0 &&
              config_validate(&config) != 0,
          "invalid route_include is rejected");
    unlink(path);

    check(write_temp_file(missing_dns_conf, path, sizeof(path)) == 0,
          "write dns_auto without servers fixture");
    check(config_load(path, &config) == 0 &&
              config_validate(&config) != 0,
          "dns_auto without dns_servers is rejected");
    unlink(path);

    check(write_temp_file(server_conf, path, sizeof(path)) == 0,
          "write server route automation fixture");
    check(config_load(path, &config) == 0 &&
              config_validate(&config) != 0,
          "route automation keys are rejected in server mode");
    unlink(path);
}

/*
 * Per-client limits: the configuration parser, the token bucket and the
 * quota. The data path needs a TUN device and root, so the maths is
 * tested here at the same layer the server calls.
 */
static void test_client_policy(void)
{
    static const char server_config[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "client_rate_limit = alice 50000\n"
        "client_quota = alice 10240\n";
    static const char unknown_client[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_rate_limit = carol 1000\n";
    static const char oversized_quota[] =
        "mode = server\n"
        "tun_address = fd00::1/64\n"
        "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "client_quota = alice 99999999\n";
    pipesix_config_t config;
    pipesix_bucket_t bucket;
    pipesix_quota_t quota;
    char path[64];

    check(write_temp_file(server_config, path, sizeof(path)) == 0,
          "write per-client policy fixture");
    check(config_load(path, &config) == 0, "load per-client policy fixture");
    unlink(path);
    check(config.policy_count == 1,
          "rate and quota share one policy entry");
    check(config.policies[0].rate_kbps == 50000, "rate limit parsed");
    check(config.policies[0].quota_mib == 10240, "quota parsed");

    check(write_temp_file(unknown_client, path, sizeof(path)) == 0,
          "write unknown-client policy fixture");
    check(config_load(path, &config) != 0,
          "a limit for an unknown client is rejected");
    unlink(path);

    check(write_temp_file(oversized_quota, path, sizeof(path)) == 0,
          "write oversized-quota fixture");
    check(config_load(path, &config) != 0, "an oversized quota is rejected");
    unlink(path);

    /* A 1 MB/s bucket starts full, then only refills with time. */
    policy_bucket_init(&bucket, 1000000u, 1000u);
    check(policy_bucket_allow(&bucket, 1500u, 1000u) == 1,
          "bucket allows a packet from the initial burst");
    check(policy_bucket_allow(&bucket, 1000000u, 1000u) == 0,
          "bucket refuses more than it holds");
    check(policy_bucket_allow(&bucket, 1000000u, 1100u) == 1,
          "bucket refills after a second");
    check(policy_bucket_allow(&bucket, 1000000u, 1150u) == 0,
          "bucket refuses what the refill does not cover");

    policy_bucket_init(&bucket, 0u, 0u);
    check(policy_bucket_allow(&bucket, 65535u, 0u) == 1,
          "an unlimited bucket always allows");

    /* A very low rate keeps a one-packet burst. */
    policy_bucket_init(&bucket, 100u, 0u);
    check(policy_bucket_allow(&bucket, 1500u, 0u) == 1,
          "a slow bucket still passes one full packet");

    policy_quota_init(&quota, 1000u);
    check(policy_quota_remaining(&quota, 100) == 1000u,
          "an untouched quota is reported in full");
    check(policy_quota_charge(&quota, 600u, 100) == 1, "quota under limit");
    check(policy_quota_remaining(&quota, 100) == 400u,
          "quota remaining follows the charge");
    check(policy_quota_charge(&quota, 600u, 100) == 0, "quota over limit");
    check(policy_quota_remaining(&quota, 100) == 0u,
          "an exhausted quota reports nothing left");
    check(policy_quota_remaining(&quota, 101) == 1000u,
          "a new day is reported as a full quota");
    check(policy_quota_charge(&quota, 600u, 101) == 1,
          "quota resets on a new day");

    policy_quota_init(&quota, 0u);
    check(policy_quota_charge(&quota, 1u << 20, 100) == 1,
          "an unlimited quota always allows");
    check(policy_quota_remaining(&quota, 100) == 0u,
          "an unlimited quota reports no remaining budget");

    /* Usage is counted even without a quota, for --usage. */
    check(policy_quota_used(&quota, 100) == (1u << 20),
          "an unlimited quota still counts usage");
    check(policy_quota_used(&quota, 101) == 0u,
          "usage belongs to the day it was charged");

    policy_quota_restore(&quota, 2048u, 100);
    check(policy_quota_used(&quota, 100) == 2048u,
          "a restored counter is visible again");

    /* Period arithmetic, anchored on 2026-11-15 00:00 UTC. */
    {
        static const time_t nov15 = (time_t)1794700800;
        int period_day = policy_period(nov15, POLICY_PERIOD_DAILY);
        int period_month = policy_period(nov15, POLICY_PERIOD_MONTHLY);

        check(period_day == 20772, "a timestamp maps to its UTC day");
        check(period_month == 2026 * 12 + 10,
              "a timestamp maps to its calendar month");
        check(policy_period_start(period_day, POLICY_PERIOD_DAILY) == nov15,
              "a daily period starts at midnight");
        check(policy_period_start(period_month, POLICY_PERIOD_MONTHLY) ==
                  (time_t)1793491200,
              "a monthly period starts on the first");
        check(policy_period_end(period_month, POLICY_PERIOD_MONTHLY) ==
                  (time_t)1796083200,
              "a monthly period ends before the next month");
        check(policy_period_end(period_day, POLICY_PERIOD_DAILY) -
                  policy_period_start(period_day, POLICY_PERIOD_DAILY) ==
              86400,
              "a daily period is exactly one day");
    }

    {
        /* Change the limit through a reload, and check a warning parses. */
        static const char warn_config[] =
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "quota_period = monthly\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "client_quota = alice 100\n"
            "client_quota_warn = alice 90\n";
        static const char warn_without_quota[] =
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "client_quota_warn = alice 90\n";

        check(write_temp_file(warn_config, path, sizeof(path)) == 0,
              "write the quota warning fixture");
        check(config_load(path, &config) == 0,
              "load the quota warning fixture");
        unlink(path);
        check(config_validate(&config) == 0,
              "a warning with a quota validates");
        check(config.quota_period == 1, "monthly quota period parsed");
        check(config_find_policy(&config, "alice") != NULL &&
              config_find_policy(&config, "alice")->warn_percent == 90u,
              "the warning threshold is parsed");

        check(write_temp_file(warn_without_quota, path, sizeof(path)) == 0,
              "write the warning without a quota fixture");
        check(config_load(path, &config) == 0,
              "load the warning without a quota fixture");
        unlink(path);
        check(config_validate(&config) != 0,
              "a warning without a quota is rejected");
    }

    {
        /* The CLI rewrites limit lines and keeps everything else. */
        static const char limits_fixture[] =
            "# limits fixture\n"
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "client_quota = alice 100\n"
            "client_rate_limit = alice 5000\n";
        uint64_t rate = 9000;
        uint64_t quota_mib = 200;
        uint64_t warn = 80;
        char body[1024];
        FILE *fp;
        size_t have;

        check(write_temp_file(limits_fixture, path, sizeof(path)) == 0,
              "write the limits fixture");
        check(config_load(path, &config) == 0, "load the limits fixture");

        check(config_set_limits(&config, "alice", &rate, NULL, NULL, NULL,
                                NULL) == 0,
              "set-limit rewrites the rate");
        check(config_find_policy(&config, "alice") != NULL &&
              config_find_policy(&config, "alice")->rate_kbps == 9000u,
              "the new rate is in memory");
        check(config_find_policy(&config, "alice")->quota_mib == 100u,
              "an unspecified quota is kept");

        check(config_set_limits(&config, "alice", NULL, NULL, NULL,
                                &quota_mib, &warn) == 0,
              "set-limit adds a warning");
        check(config_find_policy(&config, "alice")->warn_percent == 80u,
              "the warning is in memory");

        fp = fopen(path, "r");
        have = (fp != NULL) ? fread(body, 1, sizeof(body) - 1, fp) : 0;
        if (fp != NULL) {
            fclose(fp);
        }
        body[have] = '\0';
        check(strstr(body, "# limits fixture") != NULL,
              "comments survive a limit rewrite");
        check(strstr(body, "client_quota = alice 200") != NULL,
              "the rewritten quota is in the file");
        check(strstr(body, "client_quota_warn = alice 80") != NULL,
              "the warning is in the file");

        check(config_clear_limits(&config, "alice") == 0,
              "clear-limit removes the limits");
        check(config_find_policy(&config, "alice") == NULL,
              "no policy survives clear-limit");
        check(config_clear_limits(&config, "alice") != 0,
              "clearing absent limits is refused");
        unlink(path);
    }

    {
        static const char extras_fixture[] =
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "audit_log = /tmp/pipesix-audit.log\n"
            "endpoint_failback = on\n"
            "endpoint_failback_interval = 30\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "client_next = alice: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
            "client_disabled = alice\n"
            "client_expires = alice 2030-01-01\n"
            "client_rate_limit = alice 5000\n"
            "client_rate_limit_in = alice 1000\n"
            "client_rate_limit_out = alice 2000\n";
        const pipesix_client_cred_t *cred;
        const pipesix_client_policy_t *policy;

        check(write_temp_file(extras_fixture, path, sizeof(path)) == 0,
              "write the extended client fixture");
        check(config_load(path, &config) == 0,
              "load the extended client fixture");
        unlink(path);
        check(config_validate(&config) == 0,
              "the extended client fixture validates");
        cred = config_find_client(&config, "alice");
        check(cred != NULL && cred->has_next_secret,
              "a staged key is parsed");
        check(cred != NULL && cred->disabled,
              "a disabled client is parsed");
        check(cred != NULL && cred->has_expiry &&
              cred->expires_at > 0, "a client expiry is parsed");
        policy = config_find_policy(&config, "alice");
        check(policy != NULL && policy->rate_in_set &&
              policy->rate_in_kbps == 1000u, "the inbound rate is parsed");
        check(policy != NULL && policy->rate_out_set &&
              policy->rate_out_kbps == 2000u, "the outbound rate is parsed");
        check(config.endpoint_failback &&
              config.endpoint_failback_interval == 30,
              "failback settings are parsed");
        check(strcmp(config.audit_log, "/tmp/pipesix-audit.log") == 0,
              "the audit path is parsed");
    }

#if !defined(_WIN32)
    {
        struct group *group = getgrgid(getgid());

        if (group != NULL) {
            char fixture[512];
            char bad_fixture[512];

            snprintf(fixture, sizeof(fixture),
                     "mode = server\n"
                     "tun_address = fd00::1/64\n"
                     "control_group = %s\n"
                     "control_admin_group = %s\n"
                     "control_operator_group = %s\n"
                     "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                     group->gr_name, group->gr_name, group->gr_name);
            check(write_temp_file(fixture, path, sizeof(path)) == 0,
                  "write the control-group fixture");
            check(config_load(path, &config) == 0,
                  "load the control-group fixture");
            check(strcmp(config.control_group, group->gr_name) == 0,
                  "control_group is parsed");
            check(strcmp(config.control_admin_group, group->gr_name) == 0,
                  "control_admin_group is parsed");
            check(strcmp(config.control_operator_group, group->gr_name) == 0,
                  "control_operator_group is parsed");
            check(config_validate(&config) == 0,
                  "existing control groups validate");
            unlink(path);

            snprintf(bad_fixture, sizeof(bad_fixture),
                     "mode = server\n"
                     "tun_address = fd00::1/64\n"
                     "control_admin_group = %s\n"
                     "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                     group->gr_name);
            check(write_temp_file(bad_fixture, path, sizeof(path)) == 0,
                  "write the elevated-without-access fixture");
            check(config_load(path, &config) == 0,
                  "load the elevated-without-access fixture");
            check(config_validate(&config) != 0,
                  "an elevated group without control_group is rejected");
            unlink(path);
        }

        check(write_temp_file(
                  "mode = server\n"
                  "tun_address = fd00::1/64\n"
                  "control_group = pipesix-no-such-group-xyz\n"
                  "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                  path, sizeof(path)) == 0,
              "write the missing-group fixture");
        check(config_load(path, &config) == 0,
              "load the missing-group fixture");
        check(config_validate(&config) != 0,
              "a missing control_group is rejected");
        unlink(path);
    }
#endif

    {
        static const char state_fixture[] =
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        char staged[PIPESIX_KEY_LEN * 2 + 1];
        uint64_t in_rate = 1234;
        const pipesix_client_cred_t *cred;
        const pipesix_client_policy_t *policy;

        check(write_temp_file(state_fixture, path, sizeof(path)) == 0,
              "write the key rotation fixture");
        check(config_load(path, &config) == 0,
              "load the key rotation fixture");

        check(config_stage_key(&config, "alice", staged, sizeof(staged)) == 0,
              "stage a replacement key");
        cred = config_find_client(&config, "alice");
        check(cred != NULL && cred->has_next_secret &&
              strcmp(cred->next_secret, staged) == 0,
              "the staged key is in memory");

        check(config_promote_key(&config, "alice") == 0,
              "promote the staged key");
        cred = config_find_client(&config, "alice");
        check(cred != NULL && !cred->has_next_secret &&
              strcmp(cred->secret, staged) == 0,
              "promotion makes the staged key current");

        check(config_stage_key(&config, "alice", staged, sizeof(staged)) == 0,
              "stage another replacement key");
        check(config_abort_key(&config, "alice") == 0,
              "abort the staged key");
        cred = config_find_client(&config, "alice");
        check(cred != NULL && !cred->has_next_secret,
              "aborting removes the staged key");

        check(config_set_client_disabled(&config, "alice", 1) == 0,
              "disable a client");
        check(config_find_client(&config, "alice")->disabled,
              "the disabled state is in memory");
        check(config_set_client_disabled(&config, "alice", 0) == 0,
              "enable a client");
        check(!config_find_client(&config, "alice")->disabled,
              "the enabled state is in memory");

        check(config_set_client_expiry(&config, "alice", "2030-01-01") == 0,
              "set a client expiry");
        cred = config_find_client(&config, "alice");
        check(cred != NULL && cred->has_expiry && cred->expires_at > 0,
              "the expiry is in memory");
        check(config_set_client_expiry(&config, "alice", "never") == 0,
              "clear a client expiry");
        check(!config_find_client(&config, "alice")->has_expiry,
              "the cleared expiry is in memory");

        check(config_set_limits(&config, "alice", NULL, &in_rate, NULL,
                                NULL, NULL) == 0,
              "set an inbound-only rate");
        policy = config_find_policy(&config, "alice");
        check(policy != NULL && policy->rate_in_set &&
              policy->rate_in_kbps == 1234u && !policy->rate_out_set,
              "the inbound rate is rewritten on its own");
        unlink(path);
    }

    {
        /* The state file round-trips today's usage per client id. */
        policy_usage_t saved[2];
        policy_usage_t loaded[2];
        char state_path[64];
        int loaded_monthly = -1;
        int loaded_count = -1;

        snprintf(state_path, sizeof(state_path), "/tmp/pipesix_state_%ld",
                 (long)getpid());
        unlink(state_path);

        memset(saved, 0, sizeof(saved));
        snprintf(saved[0].id, sizeof(saved[0].id), "%s", "alice");
        saved[0].period = 20000;
        saved[0].used = 123456789u;
        snprintf(saved[1].id, sizeof(saved[1].id), "%s", "bob");
        saved[1].period = 20000;
        saved[1].used = 42u;

        check(policy_state_save(state_path, 0, saved, 2) == 0,
              "save the quota state");
        check(policy_state_load(state_path, &loaded_monthly, loaded, 2,
                                &loaded_count) == 0,
              "load the quota state");
        check(loaded_count == 2 && loaded_monthly == 0,
              "every client is restored with the period kind");
        check(strcmp(loaded[0].id, "alice") == 0 &&
              loaded[0].period == 20000 && loaded[0].used == 123456789u,
              "the state file round-trips");

        check(policy_state_save(state_path, 1, saved, 2) == 0,
              "save a monthly quota state");
        loaded_monthly = -1;
        check(policy_state_load(state_path, &loaded_monthly, loaded, 2,
                                &loaded_count) == 0 && loaded_monthly == 1,
              "the period kind is recorded");

        unlink(state_path);
        loaded_count = -1;
        check(policy_state_load(state_path, &loaded_monthly, loaded, 2,
                                &loaded_count) == 0 && loaded_count == 0,
              "a missing state file is not an error");
    }

    {
        /* A SIGHUP reload applies a changed limit to the live table. */
        static const char before_reload[] =
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "client_quota = alice 1\n";
        static const char after_reload[] =
            "mode = server\n"
            "tun_address = fd00::1/64\n"
            "client = alice: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "client_quota = alice 2\n"
            "client_rate_limit = alice 1000\n";

        check(write_temp_file(before_reload, path, sizeof(path)) == 0,
              "write the policy reload fixture");
        check(config_load(path, &config) == 0,
              "load the policy reload fixture");
        check(config.policy_count == 1 && config.policies[0].quota_mib == 1u,
              "the initial limit is parsed");
        check(overwrite_file(path, after_reload) == 0,
              "rewrite the policy reload fixture");
        check(config_reload_runtime(&config) == 0,
              "reload applies per-client limits");
        check(config.policy_count == 1 &&
              config.policies[0].quota_mib == 2u &&
              config.policies[0].rate_kbps == 1000u,
              "the reloaded limits take effect");
        unlink(path);
    }
}

/*
 * Server-side key files: a credential and its staged replacement can
 * live outside the main configuration, and promotion updates the file
 * that actually authenticates the client.
 */
static void test_server_secret_files(void)
{
    char dir[] = "/tmp/pipesix_srv_secret_XXXXXX";
    char main_path[256];
    char clients_path[256];
    char alice_key[256];
    char alice_next[256];
    char conf[4096];
    char staged[PIPESIX_KEY_LEN * 2 + 1];
    char current[CONFIG_MAX_SECRET];
    char body[4096];
    pipesix_config_t config;
    const pipesix_client_cred_t *cred;
    struct stat st;
    FILE *fp;
    size_t got;

    if (mkdtemp(dir) == NULL) {
        check(0, "create the server key-file fixture directory");
        return;
    }

    snprintf(main_path, sizeof(main_path), "%s/main.conf", dir);
    snprintf(clients_path, sizeof(clients_path), "%s/clients.conf", dir);
    snprintf(alice_key, sizeof(alice_key), "%s/alice.key", dir);
    snprintf(alice_next, sizeof(alice_next), "%s/alice.key.next", dir);

    check(write_file(alice_key,
                     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n") == 0,
          "write alice's server key file");
    chmod(alice_key, 0600);
    snprintf(conf, sizeof(conf),
             "client_secret_file = alice %s\n"
             "client_route = alice fd00:1::/64\n",
             alice_key);
    check(write_file(clients_path, conf) == 0,
          "write the included key-file credential");
    snprintf(conf, sizeof(conf),
             "mode = server\n"
             "tun_address = fd00::1/64\n"
             "include = %s\n"
             "client = bob: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
             "client_route = bob fd00:2::/64\n",
             clients_path);
    check(write_file(main_path, conf) == 0,
          "write the server key-file configuration");
    check(config_load(main_path, &config) == 0,
          "load a server key from a file");
    check(config_validate(&config) == 0,
          "the server key-file configuration validates");
    cred = config_find_client(&config, "alice");
    check(cred != NULL &&
              strcmp(cred->secret,
                     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0,
          "client_secret_file supplies the current key");
    check(cred != NULL && strcmp(cred->secret_file, alice_key) == 0,
          "the resolved key-file path is retained");

    strcpy(current, config_find_client(&config, "alice")->secret);
    check(config_stage_key(&config, "alice", staged, sizeof(staged)) == 0,
          "stage a key for a file-backed client");
    cred = config_find_client(&config, "alice");
    check(cred != NULL && cred->has_next_secret &&
              strcmp(cred->next_secret, staged) == 0,
          "the file-backed staged key is in memory");
    check(cred != NULL && strcmp(cred->next_file, alice_next) == 0,
          "the staged key file uses the .next path");
    check(strcmp(config_find_client(&config, "alice")->secret, current) == 0,
          "staging does not replace the current key file");
    check(stat(alice_next, &st) == 0 && (st.st_mode & 0777) == 0600,
          "the staged key file is mode 0600");

    fp = fopen(main_path, "r");
    got = (fp != NULL) ? fread(body, 1, sizeof(body) - 1, fp) : 0;
    if (fp != NULL) {
        fclose(fp);
    }
    body[got] = '\0';
    check(strstr(body, "client_next_file = alice ") != NULL,
          "staging writes a path, not the secret, into the main file");
    check(strstr(body, staged) == NULL,
          "the staged secret is absent from the main file");

    check(config_promote_key(&config, "alice") == 0,
          "promote a file-backed key");
    cred = config_find_client(&config, "alice");
    check(cred != NULL && !cred->has_next_secret &&
              strcmp(cred->secret, staged) == 0,
          "promotion updates the in-memory key");
    fp = fopen(alice_key, "r");
    got = (fp != NULL) ? fread(body, 1, sizeof(body) - 1, fp) : 0;
    if (fp != NULL) {
        fclose(fp);
    }
    body[got] = '\0';
    check(strstr(body, staged) != NULL,
          "promotion updates the current key file");
    check(access(alice_next, F_OK) != 0,
          "promotion removes the staged key file");

    strcpy(current, config_find_client(&config, "alice")->secret);
    check(config_stage_key(&config, "alice", staged, sizeof(staged)) == 0,
          "stage a second file-backed key");
    check(config_abort_key(&config, "alice") == 0,
          "abort a file-backed staged key");
    cred = config_find_client(&config, "alice");
    check(cred != NULL && !cred->has_next_secret &&
              strcmp(cred->secret, current) == 0,
          "aborting keeps the current file-backed key");
    check(access(alice_next, F_OK) != 0,
          "aborting removes the staged key file");

    check(config_rotate_all_keys(&config) == 0,
          "rotate a mixed file-backed and inline client table");
    cred = config_find_client(&config, "alice");
    check(cred != NULL && strcmp(cred->secret, current) != 0,
          "rotate-all changes the file-backed key");
    check(cred != NULL && strcmp(cred->secret_file, alice_key) == 0,
          "rotate-all keeps the key-file path");
    check(config_find_client(&config, "bob") != NULL &&
              strcmp(config_find_client(&config, "bob")->secret,
                     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") != 0,
          "rotate-all also changes inline clients");
    check(config_load(main_path, &config) == 0 &&
              config_validate(&config) == 0,
          "the rotated mixed configuration still validates");

    unlink(alice_key);
    unlink(alice_next);
    unlink(clients_path);
    unlink(main_path);
    rmdir(dir);
}

int main(void)
{
    logger_init(NULL);
    logger_set_level(LOG_ERROR);

    test_sha256();
    test_hmac();
    test_hkdf();
    test_chacha20_block();
    test_chacha20_encrypt();
    test_aead_vector();
    test_key_derivation();
    test_frames();
    test_handshake_payloads();
    test_session_isolation();
    test_ipv6_validation();
    test_ipv6_prefix_match();
    test_replay();
    test_replay_wrap();
    test_config();
    test_config_credentials();
    test_strict_failover_and_quota_config();
    test_client_routes();
    test_client_policy();
    test_config_reload();
    test_credential_rotation();
    test_client_secret_rotation();
    test_rotate_all_keys();
    test_allow_client();
    test_client_provisioning();
    test_prefix_delegation();
    test_quota_state_frames();
    test_usage_history();
    test_usage_history_config();
    test_config_sources_and_acl();
    test_server_secret_files();
    test_stats_json();
    test_stats_prometheus();
    test_client_netconf_config();
    test_packet_too_big();

    printf("%d checks, %d failure(s)\n", g_checks, g_failures);
    return (g_failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
