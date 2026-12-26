/*
 * fuzz_frames.c - libFuzzer target for the untrusted-input parsers.
 *
 * Every UDP datagram reaches pipesix_frame_parse() after only a header
 * peek, and a handshake INIT payload reaches pipesix_handshake_init_peek().
 * Both are the main attack surface of the relay. This target feeds random
 * bytes to both and also through the replay and quota-state decoders.
 *
 * Build and run (Clang):
 *   make fuzz-frames
 *   ./tests/fuzz_frames -max_total_time=60
 *
 * Without libFuzzer (for example on a GCC-only host) build the
 * standalone driver with -DPIPESIX_FUZZ_STANDALONE and feed it files:
 *   make fuzz-frames-standalone
 *   ./tests/fuzz_frames_standalone corpus_file
 */

#include "proto.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fuzz_one(const uint8_t *data, size_t size)
{
    uint8_t buffer[PIPESIX_RECV_BUF_SIZE + 64];
    pipesix_frame_t frame;
    char id[PIPESIX_CLIENT_ID_MAX + 1];
    uint8_t cnonce[PIPESIX_HANDSHAKE_NONCE_LEN];
    pipesix_quota_state_t quota;
    pipesix_replay_t replay;
    uint16_t flags = 0;
    uint8_t key[PIPESIX_KEY_LEN];

    memset(key, 0x5a, sizeof(key));
    memset(buffer, 0, sizeof(buffer));
    pipesix_replay_reset(&replay);

    /* Truncate to what a real receive buffer can hold. */
    if (size > sizeof(buffer)) {
        size = sizeof(buffer);
    }
    memcpy(buffer, data, size);

    /* Header peek, then a full parse with a key and without one. */
    (void)pipesix_frame_peek(buffer, size, &flags);
    (void)pipesix_frame_parse(buffer, size, &frame, key);
    memcpy(buffer, data, size);
    (void)pipesix_frame_parse(buffer, size, &frame, NULL);

    /* Treat the same bytes as a handshake INIT payload. */
    memset(id, 0, sizeof(id));
    memset(cnonce, 0, sizeof(cnonce));
    (void)pipesix_handshake_init_peek(buffer, size, id, sizeof(id), cnonce);
    (void)pipesix_handshake_init_verify(buffer, size, key);
    (void)pipesix_handshake_resp_verify(buffer, size, key, cnonce);

    /* And as a quota-state payload. */
    (void)pipesix_quota_state_decode(buffer, size, &quota);

    /* Feed the first byte as a sequence number and the rest as bytes. */
    if (size > 0) {
        int i;

        for (i = 0; i < 8 && i < (int)size; i++) {
            (void)pipesix_replay_accept(&replay, (uint64_t)data[i] << (8 * i));
        }
    }
}

#ifdef PIPESIX_FUZZ_STANDALONE
static int read_file(const char *path, uint8_t **out, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    long len;
    uint8_t *buf;

    if (f == NULL) {
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    len = ftell(f);
    if (len < 0) {
        fclose(f);
        return -1;
    }
    rewind(f);
    buf = (uint8_t *)malloc((size_t)len + 1);
    if (buf == NULL) {
        fclose(f);
        return -1;
    }
    if (len > 0 && fread(buf, 1, (size_t)len, f) != (size_t)len) {
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    *out = buf;
    *out_len = (size_t)len;
    return 0;
}

int main(int argc, char **argv)
{
    int i;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <input-file>...\n", argv[0]);
        return 2;
    }

    for (i = 1; i < argc; i++) {
        uint8_t *data = NULL;
        size_t len = 0;

        if (read_file(argv[i], &data, &len) != 0) {
            fprintf(stderr, "cannot read %s\n", argv[i]);
            return 2;
        }
        fuzz_one(data, len);
        free(data);
    }

    return 0;
}
#else
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_one(data, size);
    return 0;
}
#endif
