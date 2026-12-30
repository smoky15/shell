#!/bin/sh
# smoky - launcher universal v3 (nol dependensi eksternal)
#
# Susunan file ini (berurutan):
#   1. kode launcher (bagian ini)
#   2. source smoky.py  (penanda #---SMOKY-PAYLOAD-BEGIN/END---)
#   3. paket python3.12 STATIS (penanda #---SMOKY-PORTABLE-PYTHON---
#      diikuti arsip tar.gz)
#
# Strategi:
#   TIER-1: ada python3 >= 3.7 di mesin -> langsung pakai (cepat,
#           ekstraksi teks saja, aman noexec /tmp).
#   TIER-2: tidak ada -> ekstrak python BAWAAN yang sepenuhnya
#           statis (tanpa glibc/lib apa pun; hanya butuh kernel
#           x86_64) ke direktori yang TERBUKTI bisa-exec (probe
#           sungguhan -> aman /tmp noexec), jalankan, lalu bersihkan.
#
# Prasyarat TIER-2: /bin/sh, tar+gzip, awk, mktemp, dan SATU
# direktori writable yang bisa-exec (home dir hampir selalu bisa).

SELF=$0
case "$SELF" in
    */*) ;;
    *)  P=$(command -v "$SELF" 2>/dev/null) || P=""
        if [ -n "$P" ]; then SELF=$P; else SELF=./$SELF; fi ;;
esac
DIR=$(dirname "$SELF")
NAME=$(basename "$SELF")
SELF=$(cd "$DIR" 2>/dev/null && pwd)/$NAME
if [ ! -r "$SELF" ]; then
    echo "smoky: tak bisa baca file sendiri ($SELF)" >&2
    exit 1
fi

# ---------- TIER-1: python3 sistem >= 3.7 ----------
PY=
for C in python3 python /usr/local/bin/python3 /usr/bin/python3 \
         /opt/bin/python3 /usr/local/bin/python /usr/bin/python; do
    if command -v "$C" >/dev/null 2>&1 &&
       "$C" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' \
             >/dev/null 2>&1; then
        PY=$C
        break
    fi
done

umask 077
if [ -n "$PY" ]; then
    TMPF=$(mktemp "${TMPDIR:-/tmp}/smoky.XXXXXX" 2>/dev/null) ||
        TMPF="${TMPDIR:-/tmp}/smoky.$$"
    trap 'rm -f "$TMPF"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    awk '/^#---SMOKY-PAYLOAD-BEGIN---\r?$/{f=1;next}
         /^#---SMOKY-PAYLOAD-END---\r?$/{f=0} f' "$SELF" > "$TMPF"
    if [ ! -s "$TMPF" ]; then
        echo "smoky: payload gagal diekstrak (file rusak?)" >&2
        exit 1
    fi
    "$PY" "$TMPF" "$@"
    exit $?
fi

# ---------- TIER-2: python bawaan (statis, nol dependensi) ----------
MARK='#---SMOKY-PORTABLE-PYTHON---'
# offset byte awal baris penanda (dihitung dengan awk, LC_ALL=C -> byte,
# tidak butuh grep -b yang belum tentu ada di busybox)
OFF=$(LC_ALL=C awk -v m="$MARK" '
    { raw = length($0); sub(/\r$/, "", $0) }
    $0 == m { print n; exit }
    { n += raw + 1 }' "$SELF")
if [ -z "$OFF" ]; then
    echo "smoky: paket python bawaan tidak ada & tak ada python3 sistem" >&2
    echo "       (butuh python3 >= 3.7 ATAU file ini utuh + tar/gzip)" >&2
    exit 1
fi
# posisi byte pertama setelah baris penanda: lewati \n (atau \r\n bila file CRLF)
START=$((OFF + ${#MARK} + 1))
if [ "$(LC_ALL=C dd if="$SELF" bs=1 skip=$((OFF + ${#MARK})) count=1 2>/dev/null)" = "$(printf '\r')" ]; then
    START=$((START + 1))
fi

# cari direktori writable yang BISA-exec (probe sungguhan)
WORK=
for D in "$DIR" "${HOME:-}" /var/tmp /dev/shm /tmp; do
    [ -n "$D" ] && [ -d "$D" ] && [ -w "$D" ] || continue
    T=$(mktemp -d "$D/smokyrun.XXXXXX" 2>/dev/null) || continue
    if ( umask 077; printf '#!/bin/sh\nexit 0\n' > "$T/.p" &&
         chmod +x "$T/.p" && "$T/.p" >/dev/null 2>&1 ); then
        WORK=$T
        break
    fi
    rm -rf "$T"
done
if [ -z "$WORK" ]; then
    echo "smoky: tidak ada direktori writable yang bisa-exec" >&2
    echo "       (dicek: $DIR, \$HOME, /var/tmp, /dev/shm, /tmp)" >&2
    exit 1
fi
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ekstrak source smoky.py (teks; noexec tak masalah)
LC_ALL=C awk '/^#---SMOKY-PAYLOAD-BEGIN---\r?$/{f=1;next}
              /^#---SMOKY-PAYLOAD-END---\r?$/{f=0} f' \
     "$SELF" > "$WORK/smoky.py"

# ekstrak python statis (tar.gz mulai byte $START; tail -c + bersifat 1-based)
if ! tail -c +$((START + 1)) "$SELF" | tar -xzf - -C "$WORK" 2>/dev/null; then
    echo "smoky: ekstrak python bawaan gagal (file rusak / tak ada tar+gzip?)" >&2
    exit 1
fi
if [ ! -x "$WORK/portpy/bin/python3" ] || [ ! -s "$WORK/smoky.py" ]; then
    echo "smoky: paket python bawaan tidak lengkap" >&2
    exit 1
fi

# PYTHONHOME menunjuk ke paket bawaan (prefix build tak ada di mesin target);
# -S: lewati import site (tak perlu site-packages, lebih cepat & mandiri).
PYTHONHOME="$WORK/portpy" PYTHONNOUSERSITE=1 \
    "$WORK/portpy/bin/python3" -S "$WORK/smoky.py" "$@"
exit $?

#---SMOKY-PAYLOAD-BEGIN---
