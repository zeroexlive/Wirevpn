/* corplink-cui: CUI window front-end.
 *   corplink-cui [--config <path>]
 * The signing secret comes from config `sign_secret` or env CORPLINK_SIGN_SECRET. */
#include "fl_ui.h"

#include <cui/cui_app.h>

#include <stdio.h>
#include <string.h>

static void frame(cui_ctx *ui, void *user) { fl_ui_frame(ui, (fl_ui_state *)user); }

int main(int argc, char **argv) {
    const char *cfg = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) cfg = argv[++i];
        else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            printf("usage: %s [--config <path>]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (fl_http_curl_global_init()) { fprintf(stderr, "curl init failed\n"); return 1; }
    static fl_ui_state s;
    char err[256] = "";
    if (fl_ui_init(&s, cfg, fl_http_curl_transport(), err, sizeof err)) {
        fprintf(stderr, "config: %s\n", err);
        fl_http_curl_global_cleanup();
        return 1;
    }
    int rc = cui_app_run(&(cui_app_desc){ .title = "CorpLink", .width = 820, .height = 640,
                                          .min_width = 480, .min_height = 420, .follow_system_theme = true,
                                          .app_id = "org.corplink_c.CorpLink" },
                         frame, &s);
    fl_ui_shutdown(&s);
    fl_http_curl_global_cleanup();
    return rc;
}
