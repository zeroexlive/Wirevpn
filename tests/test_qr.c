/* QR encoder tests. The matrix hashes are regression anchors; the encoder
 * output was verified by decoding rendered matrices with zxing-cpp across
 * versions 1..20 (byte mode, EC level M) during development. */
#include "test.h"
#include "fl_qr.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint32_t matrix_hash(const fl_qr *qr) {
    uint32_t h = 2166136261u;
    for (int y = 0; y < qr->size; y++)
        for (int x = 0; x < qr->size; x++) {
            h ^= (uint32_t)fl_qr_module(qr, x, y);
            h *= 16777619u;
        }
    return h;
}

void suite_qr(void) {
    fl_qr qr;
    CHECK_INT(fl_qr_encode("HELLO WORLD", &qr), 0);
    CHECK_INT(qr.version, 1);
    CHECK_INT(qr.size, 21);
    CHECK_INT(matrix_hash(&qr), 0x19c569d5u);
    /* finder pattern, timing, dark module */
    CHECK(fl_qr_module(&qr, 0, 0) && fl_qr_module(&qr, 6, 0) && !fl_qr_module(&qr, 7, 0));
    CHECK(fl_qr_module(&qr, 3, 3) && !fl_qr_module(&qr, 1, 1));
    CHECK(fl_qr_module(&qr, 8, 6) && !fl_qr_module(&qr, 9, 6));
    CHECK(fl_qr_module(&qr, 8, qr.size - 8));
    CHECK_INT(fl_qr_module(&qr, -1, 0), 0);
    CHECK_INT(fl_qr_module(&qr, qr.size, 0), 0);

    CHECK_INT(fl_qr_encode("https://example.com/login?token=abc123", &qr), 0);
    CHECK_INT(qr.version, 3);
    CHECK_INT(matrix_hash(&qr), 0xa4481b3bu);

    char buf[700];
    memset(buf, 'x', 200);
    buf[200] = 0;
    CHECK_INT(fl_qr_encode(buf, &qr), 0);
    CHECK_INT(qr.version, 10);
    CHECK_INT(matrix_hash(&qr), 0x72dee2bdu);

    /* capacity: 666 bytes fits version 20, 667 does not */
    memset(buf, 'z', 666);
    buf[666] = 0;
    CHECK_INT(fl_qr_encode(buf, &qr), 0);
    CHECK_INT(qr.version, 20);
    CHECK_INT(qr.size, 97);
    memset(buf, 'z', 667);
    buf[667] = 0;
    CHECK_INT(fl_qr_encode(buf, &qr), -1);
    CHECK_INT(fl_qr_encode("", &qr), -1);
    CHECK_INT(fl_qr_encode(NULL, &qr), -1);
}
