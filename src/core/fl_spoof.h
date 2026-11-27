/* fl_spoof.h - the ONE place that defines how this client identifies itself.
 *
 * Build requirement: every login/device/VPN request reports the client as a
 * WINDOWS CorpLink install and carries NO information read from the real
 * machine. Nothing in this project calls uname(), gethostname(), reads
 * /etc/os-release, /etc/machine-id, DMI/SMBIOS, MAC addresses or similar.
 * Every value below is a constant; the per-install identifiers (device_id,
 * device_name) are random and generated once into the config file.
 *
 * Every field can be overridden at runtime from the "spoof" object of the
 * config file (see fl_config.c), so it can be matched to the Windows fleet of
 * a given tenant without rebuilding. The values here are plausible defaults,
 * not observed Windows-client values (the Windows client was not analysed):
 * treat them as a best guess and adjust if a tenant rejects them.
 */
#ifndef FL_SPOOF_H
#define FL_SPOOF_H

/* CorpLink release this client claims to be (v3.2.16 is the analysed build). */
#define FL_SPOOF_APP_VERSION   "3.2.16"
#define FL_SPOOF_BUILD_NUMBER  "8362"
#define FL_SPOOF_CLIENT_SOURCE "FeiLian"

/* Query-parameter / device fields. */
#define FL_SPOOF_OS            "Windows"            /* `os` query param */
#define FL_SPOOF_OS_VERSION    "10.0.19045"         /* `os_version` (Windows 10 22H2 kernel build) */
#define FL_SPOOF_OS_RELEASE    "Windows 10 Pro"     /* `os_release` */
#define FL_SPOOF_BRAND         "LENOVO"             /* `brand` */
#define FL_SPOOF_MODEL         "ThinkPad T14 Gen 2" /* `model` */
#define FL_SPOOF_SOC           "x86_64"             /* `soc` (CPU architecture) */
#define FL_SPOOF_LANGUAGE      "en"                 /* `language` */

/* User-Agent. The daemon's format string is "CorpLink/%s (%s; %s %s; %s)"
 * (SPEC_CLIENT_API.md 6.5). Which fields fill it is unknown; we use
 * (app_version; ua_platform; ua_os_name os_version; language), e.g.
 *   CorpLink/3.2.16 (windows; Windows 10.0.19045; en) */
#define FL_SPOOF_UA_FORMAT     "CorpLink/%s (%s; %s %s; %s)"
#define FL_SPOOF_UA_PLATFORM   "windows"
#define FL_SPOOF_UA_OS_NAME    "Windows"

/* Prefix of the random, stable device_name stored in config. Windows' default
 * computer names look like DESKTOP-XXXXXXX (7 upper-case alphanumerics). */
#define FL_SPOOF_DEVICE_NAME_PREFIX "DESKTOP-"

#endif
