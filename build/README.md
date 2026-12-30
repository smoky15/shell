# build/ - resep merakit ulang file `smoky` (universal v3)

Pola kerja (wajib tiap kali `smoky.py` berubah, misal batch CVE baru):

1. Edit & verifikasi `smoky.py` (aturan biasa: ast 3.6, pyflakes, push).
2. Rakit ulang file `smoky` memakai resep di bawah.
3. Verifikasi statis (skrip `pack_smoky.sh` sudah memuat semua cek).
4. Push DUA-DUANYA (`smoky.py` + `smoky`) ke GitHub.

## Isi

- `head_v3.sh`   - kepala launcher sh (tier-1 python sistem, tier-2 python statis bawaan).
- `build_portpy.sh` - resep build python 3.12.10 STATIS + modul builtin di WSL.
- `pack_smoky.sh`   - perakit + verifikasi statis + uji launcher (payload tiruan).

## Cara pakai (di WSL)

```sh
bash build/build_portpy.sh          # sekali saja / kalau portpy hilang (~10 menit)
bash build/pack_smoky.sh            # rakit + verifikasi; hasil: smoky.universal
# lalu salin ke clone repo sebagai "smoky", commit + push dua-duanya
```

Catatan: `pack_smoky.sh` menghasilkan file akhir berukuran ± 11,8 MB
(kepala + smoky.py + paket python statis ± 6,4 MB gzip / 55 MB terekstrak).
