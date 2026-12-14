#!/bin/bash
# =============================================================================
# setup-homebrew-pengguna.sh  v1.4
# DAT IT Security
#
# Penyiapan Homebrew untuk akun Pengguna tanpa hak administrator di macOS
# Apple Silicon. Homebrew (/opt/homebrew) dimiliki akun Pengguna, sehingga
# Pengguna dapat memasang paket sendiri tanpa kata sandi Admin.
# Acuan: Panduan Homebrew untuk Pengguna Non-Admin di macOS (v0.1).
#
# Pemakaian (jalankan dengan "bash", JANGAN dengan sudo):
#   1. Dari akun Admin   : bash setup-homebrew-pengguna.sh <akun_admin> <nama_pengguna>
#                          (kata "admin" juga diterima sebagai pengganti <akun_admin>)
#   2. Dari akun Pengguna: bash setup-homebrew-pengguna.sh cek
#
# Mode "admin" mengerjakan langkah A2, A3, A4 dan B1 panduan.
# Mode "cek" mengerjakan langkah B2 dan verifikasi sisi Pengguna.
# Penjadwal pembaruan otomatis (A5) tidak termasuk.
# =============================================================================

set -uo pipefail

BREW_PREFIX="/opt/homebrew"
BREW_BIN="$BREW_PREFIX/bin/brew"
INSTALL_URL="https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh"
STAMP="$(date +%Y%m%d-%H%M%S)"
JUMLAH_GAGAL=0

info()  { printf '\n==> %s\n' "$*"; }
ok()    { printf '  [OK]    %s\n' "$*"; }
awas()  { printf '  [AWAS]  %s\n' "$*"; }
gagal() { printf '  [GAGAL] %s\n' "$*"; JUMLAH_GAGAL=$((JUMLAH_GAGAL + 1)); }
henti() { printf '\nBERHENTI: %s\n' "$*" >&2; exit 1; }

tanya() {
  local jawab
  # Baca dari terminal, bukan stdin, agar tetap bisa dijawab saat skrip
  # dijalankan lewat pipe (curl ... | bash -s ...).
  read -r -p "$1 [y/N] " jawab </dev/tty
  [[ "$jawab" =~ ^[Yy]$ ]]
}

anggota_admin() {
  id -Gn "$1" 2>/dev/null | tr ' ' '\n' | grep -qx admin
}

pakai() {
  cat <<'TEKS'
Pemakaian:
  Dari akun Admin   : bash setup-homebrew-pengguna.sh <akun_admin> <nama_pengguna>
  Dari akun Pengguna: bash setup-homebrew-pengguna.sh cek

<akun_admin> adalah nama pendek akun Admin yang sedang login. Kata "admin"
juga diterima. <nama_pengguna> adalah nama pendek akun Pengguna (cek dengan
"whoami" di akun tersebut). Keduanya ditulis tanpa tanda < >.

Contoh, login sebagai dat, akun Pengguna bernama daffa:
  bash setup-homebrew-pengguna.sh dat daffa

Jalankan dengan "bash", jangan dengan sudo.
TEKS
}

prasyarat_umum() {
  [ "$(uname -s)" = "Darwin" ] || henti "Skrip ini hanya untuk macOS."
  [ "$(uname -m)" = "arm64" ] || henti "Skrip ini hanya untuk Mac Apple Silicon. Jika Mac Anda Apple Silicon, pastikan Terminal tidak berjalan lewat Rosetta."
  [ "$EUID" -ne 0 ] || henti "Jangan jalankan dengan sudo atau sebagai root. Skrip akan meminta sudo sendiri saat diperlukan."
}

# -----------------------------------------------------------------------------
# Mode admin
# -----------------------------------------------------------------------------
mode_admin() {
  local P="${1:-}"
  [ -n "$P" ] || { pakai; henti "Nama akun Pengguna belum diisi."; }

  prasyarat_umum
  anggota_admin "$USER" || henti "Akun '$USER' bukan Admin. Jalankan mode ini dari akun Admin."
  [ "$P" != "$USER" ] || henti "Nama Pengguna tidak boleh sama dengan akun Admin yang sedang dipakai."

  # --- A1: akun Pengguna harus sudah ada dan bukan admin ---------------------
  info "A1. Memeriksa akun Pengguna '$P'"
  if ! id "$P" >/dev/null 2>&1; then
    henti "Akun '$P' belum ada. Buat dulu lewat System Settings > Users & Groups > Add User dengan tipe Standard, lalu jalankan ulang skrip."
  fi
  if anggota_admin "$P"; then
    henti "Akun '$P' adalah anggota grup admin. Ubah ke Standard di System Settings > Users & Groups, lalu jalankan ulang skrip."
  fi
  ok "Akun '$P' ada dan bukan anggota grup admin."

  local HOME_P
  HOME_P="$(dscl . -read "/Users/$P" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  [ -n "$HOME_P" ] || henti "Direktori home akun '$P' tidak ditemukan di direktori pengguna macOS."

  printf '\nRingkasan yang akan dikerjakan:\n'
  printf '  - Pasang Homebrew di %s (jika belum ada)\n' "$BREW_PREFIX"
  printf '  - Serahkan kepemilikan %s ke %s\n' "$BREW_PREFIX" "$P"
  printf '  - Hapus Homebrew dari PATH akun Admin (%s) dan /etc/paths.d\n' "$USER"
  printf '  - Atur PATH dan ~/Applications untuk %s (%s)\n\n' "$P" "$HOME_P"
  tanya "Lanjutkan?" || henti "Dibatalkan."

  info "Meminta hak sudo (kata sandi Admin)"
  sudo -v || henti "sudo gagal."

  if [ ! -d "$HOME_P" ]; then
    info "Membuat direktori home untuk '$P'"
    sudo createhomedir -c -u "$P" >/dev/null || henti "Gagal membuat direktori home. Login sekali sebagai '$P', lalu jalankan ulang skrip."
    ok "Direktori home $HOME_P dibuat."
  fi

  # --- A2: pasang Homebrew ----------------------------------------------------
  info "A2. Memasang Homebrew"
  if [ -x "$BREW_BIN" ]; then
    local PEMILIK_SAAT_INI
    PEMILIK_SAAT_INI="$(stat -f %Su "$BREW_PREFIX")"
    ok "Homebrew sudah terpasang di $BREW_PREFIX (pemilik saat ini: $PEMILIK_SAAT_INI). Pemasangan dilewati."
    if [ "$PEMILIK_SAAT_INI" != "$P" ] && ! anggota_admin "$PEMILIK_SAAT_INI"; then
      awas "Pemilik saat ini adalah akun non-admin lain ('$PEMILIK_SAAT_INI')."
      awas "Untuk rotasi laptop, panduan menyarankan hapus $BREW_PREFIX lalu pasang ulang."
      tanya "Tetap serahkan kepemilikan ke '$P' tanpa memasang ulang?" || henti "Dibatalkan."
    fi
  else
    echo "  Pemasang resmi Homebrew akan berjalan dan mungkin meminta konfirmasi (tekan RETURN)."
    echo "  Abaikan bagian \"Next steps\" di akhir: JANGAN jalankan perintah brew shellenv di akun Admin."
    /bin/bash -c "$(curl -fsSL "$INSTALL_URL")" </dev/tty || henti "Pemasangan Homebrew gagal."
    [ -x "$BREW_BIN" ] || henti "Pemasangan selesai, tetapi $BREW_BIN tidak ditemukan."
    ok "Homebrew terpasang."
  fi

  # --- A3: serahkan kepemilikan ---------------------------------------------
  info "A3. Menyerahkan kepemilikan $BREW_PREFIX ke '$P'"
  sudo chown -R "$P":staff "$BREW_PREFIX" || henti "chown gagal."
  if [ "$(stat -f %Su "$BREW_PREFIX")" = "$P" ]; then
    ok "Pemilik $BREW_PREFIX sekarang '$P'."
  else
    henti "Pemilik $BREW_PREFIX belum berubah."
  fi
  echo "  Mulai saat ini akun Admin TIDAK BOLEH menjalankan brew atau biner apa pun dari $BREW_PREFIX."

  # --- A4: Homebrew keluar dari PATH Admin -----------------------------------
  info "A4. Menghapus Homebrew dari PATH akun Admin"
  if [ -e /etc/paths.d/homebrew ]; then
    if [ -d /etc/paths.d/homebrew ]; then
      gagal "/etc/paths.d/homebrew adalah folder. Periksa manual dengan: ls -la /etc/paths.d/homebrew"
    else
      echo "  Isi /etc/paths.d/homebrew:"
      sed 's/^/    /' /etc/paths.d/homebrew
      sudo rm /etc/paths.d/homebrew && ok "/etc/paths.d/homebrew dihapus."
    fi
  else
    ok "/etc/paths.d/homebrew tidak ada."
  fi

  local ENTRI_LAIN
  ENTRI_LAIN="$(grep -l "$BREW_PREFIX" /etc/paths /etc/paths.d/* 2>/dev/null || true)"
  if [ -n "$ENTRI_LAIN" ]; then
    gagal "Berkas berikut masih memuat $BREW_PREFIX, periksa dan hapus manual:"
    printf '%s\n' "$ENTRI_LAIN" | sed 's/^/    /'
  fi

  local f
  for f in "$HOME/.zprofile" "$HOME/.zshrc" "$HOME/.bash_profile" "$HOME/.profile"; do
    if [ -f "$f" ] && grep -q "$BREW_PREFIX" "$f"; then
      cp -p "$f" "$f.bak-$STAMP"
      sed -i '' "\#$BREW_PREFIX#d" "$f"
      ok "Baris Homebrew dihapus dari $f (cadangan: $f.bak-$STAMP)"
    fi
  done

  local HASIL_ADMIN
  HASIL_ADMIN="$(/bin/zsh -lic 'command -v brew' </dev/null 2>/dev/null | tail -n 1 || true)"
  if [ -z "$HASIL_ADMIN" ]; then
    ok "Shell baru akun Admin tidak lagi mengenali perintah brew."
  else
    gagal "Shell baru akun Admin masih mengenali brew di: $HASIL_ADMIN"
  fi

  # --- B1: atur akun Pengguna -------------------------------------------------
  # Semua penulisan memakai "sudo -u $P", jadi berkas dibuat dengan hak
  # Pengguna, bukan root, dan tidak ada kode milik Pengguna yang dijalankan.
  info "B1. Mengatur PATH dan ~/Applications untuk '$P'"
  local ZP="$HOME_P/.zprofile"

  sudo -u "$P" mkdir -p "$HOME_P/Applications" && ok "$HOME_P/Applications siap."

  if sudo -u "$P" grep -q 'brew shellenv' "$ZP" 2>/dev/null; then
    ok "Baris brew shellenv sudah ada di $ZP."
  else
    printf '%s\n' '' '# Homebrew (diatur DAT IT Security)' 'eval "$(/opt/homebrew/bin/brew shellenv)"' \
      | sudo -u "$P" tee -a "$ZP" >/dev/null && ok "Baris brew shellenv ditambahkan ke $ZP."
  fi

  if sudo -u "$P" grep -q 'HOMEBREW_CASK_OPTS' "$ZP" 2>/dev/null; then
    ok "HOMEBREW_CASK_OPTS sudah ada di $ZP."
  else
    printf '%s\n' 'export HOMEBREW_CASK_OPTS="--appdir=$HOME/Applications"' \
      | sudo -u "$P" tee -a "$ZP" >/dev/null && ok "HOMEBREW_CASK_OPTS ditambahkan ke $ZP."
  fi

  # --- Ringkasan ----------------------------------------------------------------
  info "Selesai (mode admin)"
  if [ "$JUMLAH_GAGAL" -eq 0 ]; then
    echo "  Semua langkah berhasil."
  else
    echo "  Ada $JUMLAH_GAGAL butir [GAGAL] di atas yang perlu ditangani manual."
  fi
  echo "  Langkah berikutnya: logout, login sebagai '$P', lalu jalankan:"
  case "$0" in
    /dev/fd/*|bash|-bash) echo "    jalankan perintah yang sama, dengan argumen: cek" ;;
    *)                    echo "    bash $0 cek" ;;
  esac
  [ "$JUMLAH_GAGAL" -eq 0 ]
}

# -----------------------------------------------------------------------------
# Mode cek (dijalankan oleh Pengguna)
# -----------------------------------------------------------------------------
mode_cek() {
  prasyarat_umum
  local ZP="$HOME/.zprofile"

  info "Verifikasi akun Pengguna '$USER'"

  if anggota_admin "$USER"; then
    gagal "Akun '$USER' adalah anggota grup admin. Mode cek harus dijalankan dari akun Pengguna standar."
  else
    ok "Akun '$USER' bukan anggota grup admin."
  fi

  if [ -x "$BREW_BIN" ]; then
    ok "Homebrew ada di $BREW_PREFIX."
  else
    gagal "Homebrew tidak ditemukan di $BREW_PREFIX. Jalankan mode admin terlebih dahulu."
  fi

  local PEMILIK
  PEMILIK="$(stat -f %Su "$BREW_PREFIX" 2>/dev/null || echo '-')"
  if [ "$PEMILIK" = "$USER" ]; then
    ok "Pemilik $BREW_PREFIX adalah '$USER'."
  else
    gagal "Pemilik $BREW_PREFIX adalah '$PEMILIK', seharusnya '$USER'."
  fi

  if grep -q 'brew shellenv' "$ZP" 2>/dev/null; then
    ok "PATH Homebrew diatur di $ZP."
  else
    gagal "Baris brew shellenv tidak ada di $ZP."
  fi

  if grep -q 'HOMEBREW_CASK_OPTS' "$ZP" 2>/dev/null && [ -d "$HOME/Applications" ]; then
    ok "Aplikasi cask diarahkan ke $HOME/Applications."
  else
    gagal "HOMEBREW_CASK_OPTS atau folder $HOME/Applications belum siap."
  fi

  if [ -e /etc/paths.d/homebrew ]; then
    awas "/etc/paths.d/homebrew masih ada; Homebrew ikut masuk PATH akun Admin. Laporkan ke DAT IT Security."
  fi

  if [ "$JUMLAH_GAGAL" -gt 0 ]; then
    info "Selesai: $JUMLAH_GAGAL butir [GAGAL]. Uji pemasangan dilewati."
    return 1
  fi

  info "B2. brew doctor"
  if "$BREW_BIN" doctor; then
    ok "brew doctor bersih."
  else
    awas "brew doctor memberi peringatan (lihat di atas). Peringatan tidak selalu berarti penyiapan gagal."
  fi

  if [ -d "$BREW_PREFIX/Cellar/wget" ]; then
    ok "wget sudah terpasang sebelumnya; uji pemasangan dilewati agar paket itu tidak ikut terhapus."
  elif tanya "Uji pasang formula wget, lalu hapus lagi?"; then
    if "$BREW_BIN" install wget && "$BREW_PREFIX/bin/wget" --version >/dev/null 2>&1; then
      ok "wget terpasang dan berjalan tanpa kata sandi Admin."
      "$BREW_BIN" uninstall wget >/dev/null && ok "wget dihapus kembali."
    else
      gagal "Pemasangan wget gagal."
    fi
  fi

  info "Selesai (mode cek)"
  if [ "$JUMLAH_GAGAL" -eq 0 ]; then
    echo "  Penyiapan sisi Pengguna lengkap. Buka jendela Terminal baru agar PATH terbaca."
  else
    echo "  Ada $JUMLAH_GAGAL butir [GAGAL] di atas."
  fi
  [ "$JUMLAH_GAGAL" -eq 0 ]
}

# -----------------------------------------------------------------------------
MODE="${1:-}"
if [ -n "$MODE" ] && [ "$MODE" != "admin" ] && [ "$MODE" != "cek" ]; then
  if [ "$MODE" = "$USER" ] && anggota_admin "$USER"; then
    MODE="admin"
  elif id "$MODE" >/dev/null 2>&1 && anggota_admin "$MODE"; then
    henti "Anda sedang login sebagai '$USER', bukan '$MODE'. Login sebagai '$MODE', lalu jalankan ulang."
  fi
fi

case "$MODE" in
  admin) shift; mode_admin "${1:-}" ;;
  cek)   mode_cek ;;
  *)     pakai; exit 1 ;;
esac
