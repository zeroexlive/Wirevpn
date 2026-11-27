/* fl_spoof.h - the ONE place that defines how this client identifies itself.
 *
 * Build requirement: every login/device/VPN request reports a SPOOFED
 * platform and carries NO information read from the real machine. Nothing in
 * this project calls uname(), gethostname(), reads /etc/os-release,
 * /etc/machine-id, DMI/SMBIOS, MAC addresses or similar (tests/
 * check_no_sysinfo.sh enforces it). Every value below is a constant; the
 * per-install identifiers (device_id, device_name) are random and generated
 * once into the config file.
 *
 * The reported platform is SELECTABLE (config "spoof": {"os": ...}, or the
 * selector on the company-code screen):
 *
 *   windows (default)  CorpLink/3.2.16 (windows; Windows 10.0.19045; en)
 *   macos              CorpLink/3.2.16 (macos; macOS 14.6.1; en)
 *   android            CorpLink/201000 (GooglePixel; Android 10; en)
 *
 * Each profile is an internally consistent set (os, os_version, os_release,
 * brand, model, soc, language, UA, device-name style, build number and the
 * query-parameter set that platform's client sends). Every individual field
 * can still be overridden from the config "spoof" object.
 *
 * Provenance / confidence:
 *  - Windows and macOS values are plausible defaults, not observed values
 *    (neither desktop client was analysed). The UA format string
 *    "CorpLink/%s (%s; %s %s; %s)" is from the Linux daemon (SPEC_VPN §2.1).
 *  - The Android profile follows the user's reference client
 *    (github.com/zeroexlive/Vpn), which reports itself with the corplink-go
 *    User-Agent "CorpLink/201000 (GooglePixel; Android 10; en)" (accepted by
 *    the server/WAF in the user's tests) and, for gateway-node requests, the
 *    Android 3.2.16 query set (os, os_version, app_version, brand, model,
 *    language, build_number=2008, os_version_patch, timestamp, client_source).
 *  - The `os` strings "Windows" / "Mac" / "Android" are the values the
 *    reference client's OS picker uses.
 */
#ifndef FL_SPOOF_H
#define FL_SPOOF_H

/* CorpLink release this client claims to be (v3.2.16 is the analysed build). */
#define FL_SPOOF_APP_VERSION   "3.2.16"
#define FL_SPOOF_CLIENT_SOURCE "FeiLian"

/* The daemon's UA format: (app version; platform; os name + os_version; language) */
#define FL_SPOOF_UA_FORMAT     "CorpLink/%s (%s; %s %s; %s)"

typedef enum fl_os_kind {
    FL_OS_WINDOWS = 0,
    FL_OS_MACOS,
    FL_OS_ANDROID,
    FL_OS_COUNT
} fl_os_kind;

typedef struct fl_spoof_profile {
    const char *id;             /* config value: "windows" / "macos" / "android" */
    const char *label;          /* UI label */
    /* query / device fields */
    const char *os;             /* `os` query param */
    const char *os_version;
    const char *os_release;
    const char *os_version_patch;
    const char *brand;
    const char *model;
    const char *soc;            /* CPU architecture as that platform names it */
    const char *language;
    const char *build_number;
    /* User-Agent pieces */
    const char *ua_app_version;
    const char *ua_platform;
    const char *ua_os_name;
    /* random device name: prefix + rand_len random [A-Z0-9]; rand_len 0 = prefix only */
    const char *device_name_prefix;
    int device_name_rand;
    /* 1: send the Android query set (adds os_version_patch, omits os_release/soc) */
    int android_query;
} fl_spoof_profile;

/* profile table lookup; never NULL (unknown -> Windows) */
const fl_spoof_profile *fl_spoof_profile_get(fl_os_kind k);
/* "windows"/"win", "macos"/"mac"/"darwin"/"osx", "android" (case-insensitive);
 * NULL / empty / unknown -> FL_OS_WINDOWS. *known (may be NULL) = 0 when the
 * value was not recognised. */
fl_os_kind fl_spoof_os_parse(const char *s, int *known);

#endif
