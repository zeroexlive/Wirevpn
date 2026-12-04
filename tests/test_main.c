#include "test.h"
#include "fl_http.h"

#include <stdio.h>
#include <string.h>

int t_fail, t_run;

static const struct { const char *name; void (*fn)(void); } SUITES[] = {
    { "crypto", suite_crypto }, { "sign", suite_sign }, { "util", suite_util },
    { "cookies", suite_cookies }, { "api", suite_api }, { "login", suite_login }, { "spoof", suite_spoof },
    { "wg", suite_wg }, { "framing", suite_framing }, { "wgdev", suite_wgdev }, { "vpnapi", suite_vpnapi },
    { "net", suite_net }, { "dns", suite_dns }, { "vpn", suite_vpn },
    { "f3login", suite_f3login }, { "upstream", suite_upstream }, { "netstack", suite_netstack },
    { "proxymode", suite_proxymode }, { "qr", suite_qr },
};

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "vectors")) { print_vectors(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "wg-vectors")) { print_wg_vectors(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "sign-real")) return print_sign_real();
    int ran = 0;
    for (size_t i = 0; i < sizeof SUITES / sizeof SUITES[0]; i++) {
        if (argc > 1 && strcmp(argv[1], SUITES[i].name)) continue;
        SUITES[i].fn();
        ran++;
    }
    if (!ran) { fprintf(stderr, "unknown suite %s\n", argv[1]); return 2; }
    printf("%d checks, %d failed\n", t_run, t_fail);
    return t_fail ? 1 : 0;
}
