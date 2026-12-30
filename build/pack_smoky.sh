#!/bin/bash
# Rakit smoky v3 = kepala launcher + smoky.py + paket python STATIS, lalu verifikasi statis.
# Kerangka TIDAK pernah dijalankan: uji launcher hanya memakai payload tiruan (print).
set -e
T=/mnt/c/Users/mrisk/AppData/Local/Temp/opencode
# kepala launcher: ambil dari repo (build/head_v3.sh); fallback ke salinan lokal
HEAD=${SMOKY_HEAD:-/mnt/c/Users/mrisk/shell/build/head_v3.sh}
[ -r "$HEAD" ] || HEAD=$T/smoky_head_v3.sh
[ -r "$HEAD" ] || { echo "head launcher tak ditemukan"; exit 1; }
echo "head: $HEAD"
BUILD=/tmp/portbuild/Python-3.12.10
STAGE=/tmp/portbuild/portpy
OUT=$T/smoky.universal
FAKE=/tmp/smoky_fake_test
SMOKY=/mnt/c/Users/mrisk/ROOT/smoky.py

echo "=== 0) prasyarat ==="
test -x "$BUILD/python" || { echo "biner statis belum ada"; exit 1; }
"$BUILD/python" -c "import sys; print('python statis:', sys.version.split()[0])"

echo "=== 1) strip + stage portpy (biner + stdlib) ==="
rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib/python3.12"
cp "$BUILD/python" "$STAGE/bin/python3"
strip --strip-unneeded "$STAGE/bin/python3" 2>/dev/null || true
chmod 755 "$STAGE/bin/python3"
file "$STAGE/bin/python3"
if readelf -d "$STAGE/bin/python3" 2>/dev/null | grep -q NEEDED; then
  echo "GAGAL: masih ada NEEDED"; exit 1
fi
echo "nol NEEDED OK"
(cd "$BUILD/Lib" && tar cf - \
    --exclude='./test' --exclude='./idlelib' --exclude='./lib2to3' \
    --exclude='./ensurepip' --exclude='./turtledemo' --exclude='./__pycache__' \
    --exclude='*.pyc' .) | (cd "$STAGE/lib/python3.12" && tar xf -)
echo "ukuran portpy: $(du -sh "$STAGE" | cut -f1)"
echo "--- uji PYTHONHOME + -S dgn biner stage ---"
PYTHONHOME="$STAGE" "$STAGE/bin/python3" -S -c "
import sys, zlib, binascii, socket, fcntl, resource, select, pwd, struct
import ctypes, subprocess, gzip, json, tempfile, platform, hashlib, random
import logging, argparse, getpass, encodings.utf_8, array
print('PYTHONHOME-S OK', sys.version.split()[0], '| prefix =', sys.prefix)
"

echo "=== 2) rakit file utama: kepala + smoky.py + penanda + paket ==="
cat "$HEAD" "$SMOKY" > "$OUT"
if [ -n "$(tail -c1 "$OUT")" ]; then printf '\n' >> "$OUT"; fi
printf '%s\n' '#---SMOKY-PAYLOAD-END---' >> "$OUT"
printf '%s\n' '#---SMOKY-PORTABLE-PYTHON---' >> "$OUT"
tar -C /tmp/portbuild -czf - portpy >> "$OUT"
echo "ukuran file utama: $(wc -c < "$OUT") B"

echo "=== 3) VERIFIKASI STATIS file utama ==="
L=$(grep -n -- '^#---SMOKY-PAYLOAD-BEGIN---$' "$OUT" | cut -d: -f1)
echo "BEGIN di baris $L"
head -n "$L" "$OUT" | sh -n && echo "sh -n kepala: OK"
awk '/^#---SMOKY-PAYLOAD-BEGIN---\r?$/{f=1;next} /^#---SMOKY-PAYLOAD-END---\r?$/{f=0} f' "$OUT" > /tmp/payload_check.py
python3 - <<'PYEOF'
a = open("/tmp/payload_check.py", "rb").read()
b = open("/mnt/c/Users/mrisk/ROOT/smoky.py", "rb").read()
assert a == b or a == b + b"\n", "payload beda dgn smoky.py!"
print("round-trip payload: IDENTIK (%d B)" % len(a))
PYEOF
python3 -m py_compile /tmp/payload_check.py && echo "py_compile payload: OK"
for M in SMOKY-PAYLOAD-BEGIN SMOKY-PAYLOAD-END SMOKY-PORTABLE-PYTHON; do
  C=$(grep -c -- "^#---$M---$" "$OUT")
  echo "penanda $M = $C (harus 1)"
  [ "$C" = "1" ] || exit 1
done
# offset penanda PORTABLE harus menunjuk ke byte awal tar.gz yang valid
MARK='#---SMOKY-PORTABLE-PYTHON---'
OFF=$(LC_ALL=C awk -v m="$MARK" '{ raw = length($0); sub(/\r$/, "", $0) } $0 == m { print n; exit } { n += raw + 1 }' "$OUT")
START=$((OFF + ${#MARK} + 1))
if [ "$(LC_ALL=C dd if="$OUT" bs=1 skip=$((OFF + ${#MARK})) count=1 2>/dev/null)" = "$(printf '\r')" ]; then
  START=$((START + 1))
fi
echo "offset START tar = $START"
if tail -c +$((START + 1)) "$OUT" | tar -tzf - > /tmp/tarlist.txt 2>/dev/null; then
  echo "tar.gz UTUH, isi:"
  head -5 /tmp/tarlist.txt
  grep -qx 'portpy/bin/python3' /tmp/tarlist.txt && echo "portpy/bin/python3 ADA di arsip"
  grep -qx 'portpy/lib/python3.12/os.py' /tmp/tarlist.txt && echo "stdlib ADA di arsip"
else
  echo "GAGAL: tar tak bisa dibaca dari offset"; exit 1
fi

echo "=== 4) UJI TIER-1 (python sistem ada) pakai payload tiruan ==="
L=$(grep -n -- '^#---SMOKY-PAYLOAD-BEGIN---$' "$OUT" | cut -d: -f1)
head -n "$L" "$OUT" > "$FAKE"
cat >> "$FAKE" <<'PYEOF'
import sys
print("FAKE-PAYLOAD OK ver=%s" % ".".join(map(str, sys.version_info[:2])))
print("FAKE exe=%s" % sys.executable)
PYEOF
printf '%s\n' '#---SMOKY-PAYLOAD-END---' >> "$FAKE"
printf '%s\n' '#---SMOKY-PORTABLE-PYTHON---' >> "$FAKE"
tar -C /tmp/portbuild -czf - portpy >> "$FAKE"
chmod +x "$FAKE"
sh "$FAKE" arg1 arg2
echo "rc=$? (tier-1)"

echo "=== 5) UJI TIER-2 (TANPA python3 di PATH) pakai payload tiruan ==="
rm -rf /tmp/nopbin && mkdir -p /tmp/nopbin
for X in awk mktemp dirname basename tail tar gzip dd rm chmod ls cp; do
  P=$(command -v "$X" 2>/dev/null) && ln -sf "$P" "/tmp/nopbin/$X"
done
echo "python3 di PATH tes: $(PATH=/tmp/nopbin command -v python3 || echo TIDAK ADA)"
rm -rf /tmp/smokyrun.* 2>/dev/null || true
PATH=/tmp/nopbin /bin/sh "$FAKE" tanpa-python
echo "rc=$? (tier-2)"
echo "sisa workdir tier-2: $(ls -d /tmp/smokyrun.* 2>/dev/null | wc -l) (harus 0)"

echo "=== 6) ringkasan ==="
wc -c "$OUT" "$FAKE"
sha256sum "$OUT"
echo "SEMUA VERIFIKASI SELESAI"
