/* tiny test harness */
#ifndef FL_TEST_H
#define FL_TEST_H
#include <stdio.h>
#include <string.h>

extern int t_fail, t_run;
#define CHECK(c) do { t_run++; if (!(c)) { t_fail++; fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECK_STR(a, b) do { const char *a_ = (a), *b_ = (b); t_run++; \
    if (!a_ || !b_ || strcmp(a_, b_)) { t_fail++; fprintf(stderr, "%s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__, a_ ? a_ : "(null)", b_ ? b_ : "(null)"); } } while (0)
#define CHECK_INT(a, b) do { long long a_ = (long long)(a), b_ = (long long)(b); t_run++; \
    if (a_ != b_) { t_fail++; fprintf(stderr, "%s:%d: %s = %lld, expected %lld\n", __FILE__, __LINE__, #a, a_, b_); } } while (0)

void suite_crypto(void);
void suite_sign(void);
void suite_util(void);
void suite_cookies(void);
void suite_api(void);
void suite_login(void);
void suite_spoof(void);
void suite_wg(void);
void suite_framing(void);
void suite_wgdev(void);
void suite_vpnapi(void);
void suite_net(void);
void suite_dns(void);
void suite_vpn(void);
void suite_f3login(void);
void suite_upstream(void);
void suite_netstack(void);
void suite_proxymode(void);
void suite_qr(void);
void print_wg_vectors(void);
void print_vectors(void);
int  print_sign_real(void);
#endif
