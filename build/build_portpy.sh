#!/bin/bash
# build_portpy.sh - resep build python 3.12.10 STATIS utk smoky v3 (tier-2).
# Dijalankan di WSL Ubuntu 22.04. Tidak menginstall apa pun ke sistem
# (semua di /tmp/portbuild). Hasil: /tmp/portbuild/Python-3.12.10/python
# (ELF statis, nol NEEDED) - langkah selanjutnya lihat pack_smoky.sh.
set -e
cd /tmp
mkdir -p portbuild && cd portbuild
PREFIX=$PWD/prefix
mkdir -p "$PREFIX"

echo "=== 1) unduh sumber (sekali saja) ==="
[ -f libffi-3.4.4.tar.gz ] || curl -fsSL -o libffi-3.4.4.tar.gz \
  https://github.com/libffi/libffi/releases/download/v3.4.4/libffi-3.4.4.tar.gz
[ -f Python-3.12.10.tar.xz ] || curl -fsSL -o Python-3.12.10.tar.xz \
  https://www.python.org/ftp/python/3.12.10/Python-3.12.10.tar.xz

echo "=== 2) libffi STATIS + PIC (wajib PIC, kalau tidak link _ctypes gagal) ==="
if [ ! -f .ffi_pic ]; then
  tar xzf libffi-3.4.4.tar.gz
  ( cd libffi-3.4.4
    ./configure --disable-shared --with-pic --prefix="$PREFIX" > ffi_conf.log 2>&1
    make -j"$(nproc)" > ffi_make.log 2>&1
    make install > ffi_install.log 2>&1 )
  touch .ffi_pic
fi
test -f "$PREFIX/lib/libffi.a"

echo "=== 3) configure python (TANPA -static di LDFLAGS! -static merusak link .so) ==="
[ -d Python-3.12.10 ] || tar xJf Python-3.12.10.tar.xz
cd Python-3.12.10
if [ ! -f Makefile ]; then
  PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" \
  CPPFLAGS="-I$PREFIX/include" \
  LDFLAGS="-L$PREFIX/lib -Wl,--export-dynamic" \
  ./configure --prefix="$PREFIX" --disable-shared --without-ensurepip \
    --disable-test-modules > /tmp/portbuild/py_conf.log 2>&1
fi

echo "=== 4) modul yang dibutuhkan smoky.py -> *static* (builtin) ==="
# daftar ini WAJIB lengkap: kalau ada modul stdlib yang diimpor smoky.py tapi
# tidak builtin, file target butuh .so -> kembali tergantung glibc.
NEED="array zlib binascii _socket fcntl resource select _posixsubprocess pwd _struct _stat math _random _md5 _sha1 _sha2 _sha3 _blake2 _ctypes unicodedata _bisect _heapq _queue _contextvars _pickle _statistics _csv termios"
if ! grep -q '^\*static\*' Modules/Setup.local 2>/dev/null; then
  cp Modules/Setup.stdlib /tmp/Setup.stdlib.orig
  {
    echo "*static*"
    for m in $NEED; do
      line=$(grep -E "^$m " Modules/Setup.stdlib | head -1 || true)
      if [ -n "$line" ]; then
        case "$m" in
          zlib)    echo "$line -lz";;
          _ctypes) echo "$line -lffi -ldl";;
          math)    echo "$line -lm";;
          *)       echo "$line";;
        esac
        sed -i "s|^$m |#$m |" Modules/Setup.stdlib
      else
        echo "# [tak ada di Setup.stdlib -> asumsi sudah builtin] $m"
      fi
    done
  } > Modules/Setup.local
fi

echo "=== 5) pastikan -static tak ada di Makefile (template regen = Makefile.pre) ==="
sed -i 's/ -static / /g' Makefile Makefile.pre
if grep -q -- '-static' Makefile Makefile.pre; then echo "MASIH ADA -static!"; exit 1; fi

echo "=== 6) build: biner program di-link STATIS, modul lain biarkan .so ==="
make -j"$(nproc)" LINKCC='gcc -static' > /tmp/portbuild/py_make.log 2>&1

echo "=== 7) verifikasi ==="
file python
if readelf -d python 2>/dev/null | grep -q NEEDED; then
  echo "GAGAL: masih ada NEEDED"; readelf -d python | grep NEEDED; exit 1
fi
echo "nol NEEDED -> statis penuh OK"
./python - <<'PYEOF'
mods = ("atexit base64 binascii contextlib ctypes dataclasses errno fcntl "
        "glob gzip ipaddress json os pathlib platform pwd re resource select "
        "shutil signal socket stat struct subprocess sys tempfile threading "
        "time typing zlib random hashlib logging argparse getpass "
        "contextvars selectors locale encodings.utf_8 encodings.aliases "
        "array _stat _socket _struct _ctypes _posixsubprocess itertools "
        "copyreg warnings abc io tokenize bisect heapq queue csv pickle "
        "statistics decimal unicodedata").split()
import importlib
missing = []
for m in sorted(set(mods)):
    try:
        importlib.import_module(m)
    except Exception as e:
        missing.append("%s(%s)" % (m, e))
if missing:
    print("MODUL HILANG:", "; ".join(missing))
    raise SystemExit(1)
print("SEMUA MODUL LULUS")
PYEOF
echo "build_portpy SELESAI -> lanjut pack_smoky.sh"
