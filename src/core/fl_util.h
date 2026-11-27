/* fl_util.h - small string/buffer/encoding helpers shared by the core. */
#ifndef FL_UTIL_H
#define FL_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

#define FL_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* growable byte buffer, always NUL-terminated */
typedef struct fl_buf {
    char *data;
    size_t len, cap;
} fl_buf;

int  fl_buf_append(fl_buf *b, const void *p, size_t n);
int  fl_buf_puts(fl_buf *b, const char *s);
int  fl_buf_printf(fl_buf *b, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
void fl_buf_free(fl_buf *b);
/* takes ownership of the data (never NULL on success: "" for an empty buffer) */
char *fl_buf_steal(fl_buf *b);

char *fl_strdup(const char *s);          /* NULL-safe */
char *fl_strndup(const char *s, size_t n);
void  fl_set_str(char **dst, const char *src); /* free old, dup new */
int   fl_streq(const char *a, const char *b);  /* NULL-safe */
void  fl_strlcpy(char *dst, const char *src, size_t cap);
void  fl_trim_inplace(char *s);
int   fl_strcasecmp(const char *a, const char *b);

/* lower-case hex; out must hold 2*n+1 bytes */
void   fl_hex_encode(const uint8_t *in, size_t n, char *out);
/* returns decoded length or -1 */
long   fl_hex_decode(const char *in, uint8_t *out, size_t cap);
/* standard base64 with padding; returns malloc'd string */
char  *fl_base64_encode(const uint8_t *in, size_t n);
/* returns decoded length or -1; accepts padded or unpadded std alphabet */
long   fl_base64_decode(const char *in, uint8_t *out, size_t cap);

/* RFC 3986 unreserved-only percent encoding (as Go's url.QueryEscape, but
 * spaces become %20 -> we use '+' like Go for query values). malloc'd. */
char  *fl_url_query_escape(const char *s);

/* Secure random bytes (OpenSSL RAND_bytes). 0 on success. */
int    fl_random_bytes(uint8_t *out, size_t n);

/* wipe memory that held a secret */
void   fl_secure_zero(void *p, size_t n);

#endif
