/* fl_qr.h - QR Code encoder (ISO/IEC 18004), byte mode, error-correction
 * level M, versions 1..20 (up to 666 bytes). No dependencies; written for
 * rendering the QR-login URL graphically in the window and the TUI.
 * The caller adds the 4-module quiet zone when drawing. */
#ifndef FL_QR_H
#define FL_QR_H

#include <stdint.h>

#define FL_QR_MAX_VERSION 20
#define FL_QR_MAX_SIZE (17 + 4 * FL_QR_MAX_VERSION)   /* 97 */

typedef struct fl_qr {
    int version;                              /* 1..20 */
    int size;                                 /* modules per side */
    uint8_t modules[FL_QR_MAX_SIZE * FL_QR_MAX_SIZE];  /* 1 = dark */
} fl_qr;

/* Encode text (UTF-8 bytes) at the smallest version that fits.
 * 0 on success, -1 when empty or too long. */
int fl_qr_encode(const char *text, fl_qr *out);

/* 1 when module (x, y) is dark; 0 for light or out of range */
int fl_qr_module(const fl_qr *qr, int x, int y);

#endif
