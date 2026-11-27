#!/bin/sh
# Spoofing guard (build requirement): no source under src/ may read real
# machine information that could end up on the wire. Fails on any match.
src="${1:-src}"
pattern='uname[[:space:]]*\(|gethostname|sysinfo[[:space:]]*\(|/etc/os-release|/etc/machine-id|/var/lib/dbus/machine-id|/sys/class/(dmi|net)|/proc/cpuinfo|/proc/version|getifaddrs|SIOCGIFHWADDR|getlogin|getpwuid|lsb_release|product_uuid'
hits=$(grep -rnE "$pattern" "$src" --include='*.c' --include='*.h' | grep -v 'NO-SYSINFO-OK' | grep -vE ':[0-9]+:[[:space:]]*(/\*|\*|//)')
if [ -n "$hits" ]; then
    echo "real system information is read in:"
    echo "$hits"
    exit 1
fi
echo "ok: no real system information is read under $src"
