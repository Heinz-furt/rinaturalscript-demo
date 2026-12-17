INSTRUKSI CODING & PETUNJUK PENGGUNAAN RINATURALSCRIPT (.rts)
================================================================

1. PEMISAHAN FILE & ARSITEKTUR
- .rts  : Khusus logika program native AArch64 (variabel, daftar, loop,
          percabangan, jaringan, bot, dan game loop). Dikompilasi oleh
          rtsc menjadi biner ELF64 (rts_bin) tanpa VM/interpreter.
- .rtson : Proyek lanjutan terpisah (RinaturalScript Object Notation, mirip
          JSON) untuk objek, struktur data hierarkis, konfigurasi, dan
          deklarasi body UI. Dipisah agar tidak bercampur dengan logika.

2. CARA MENULIS, KOMPILASI & MENJALANKAN DI TERMUX
Langkah 1 - Masuk folder proyek:
  cd ~/rinaturalscript-c

Langkah 2 - Buat file uji di folder tests/ menggunakan heredoc:
  cat << 'EOF' > tests/nama_uji.rts
  tampilkan "Halo RinaturalScript"
  EOF

Langkah 3 - Build compiler (jika ada perubahan C), kompilasi .rts ke biner,
beri izin eksekusi, lalu jalankan:
  make && ./rtsc tests/nama_uji.rts rts_bin && chmod +x rts_bin && ./rts_bin

Pasang rtsc ke $PREFIX/bin agar bisa dipanggil dari mana saja:
  cp rtsc $PREFIX/bin/rtsc && chmod +x $PREFIX/bin/rtsc

3. DAFTAR KEYWORD INTI & ALUR BOT
- Variabel & Daftar:
  simpan $x = 10
  daftar $arr = [1, 2, 3]
  ambil $item = $arr[$idx]
- Aritmatika:
  tambah $x = 5
  kurangi $x = 2
- Kontrol Alur & Waktu:
  ulang $kondisi: ...
  jika $kondisi: ... lainnya: ...
  lewati
  berhenti
  tunggu 0
- Output Layar:
  tampilkan "teks"
  tampilkan $variabel
- Alur Bot & Jaringan:
  terima "..."  -> Menerima / masuknya antrean event atau pesan (input)
  baca "..."    -> Membaca isi / payload pesan yang sudah masuk
  kirim "..."   -> Mengirim data / request keluar (output / jaringan)
  unduh "..."   -> Mengambil respons / data dari endpoint
  balas "..."   -> Membalas (reply) pesan atau event yang masuk

4. CONTOH KOMBINASI KATEGORI & FILE
- Fungsi/Logika (.rts) <-> Kategori Teks/Pesan:
  Logika menghitung nilai/status ($hp, $skor, $ronde), lalu memilih pesan
  tampilkan atau balas sesuai kondisi (misalnya peringatan HP kritis atau
  konfirmasi menang).
- Fungsi/Logika (.rts) <-> Kategori Jaringan & Bot:
  Loop menjalankan urutan terima -> baca -> kirim/unduh -> balas untuk
  memproses event atau paket soket/HTTP lokal maupun remote.
- Fungsi/Logika (.rts) <-> Kategori Kontrol Alur & State:
  ulang, jika/lainnya, lewati, dan berhenti mengatur transisi state game
  atau siklus bot berdasarkan batas nilai.
- Logika (.rts) <-> Objek/Data/UI (.rtson):
  .rts menjalankan logika dan I/O native, sedangkan .rtson menyimpan
  struktur objek, preset konfigurasi, dan deklarasi body UI/layout.

5. VARIASI YANG BISA DIKEMBANGKAN SELANJUTNYA
- Variasi Game Loop:
  * Combo skor beruntun jika tidak terkena hit dalam beberapa ronde
  * Fase musuh/boss berubah saat skor atau ronde mencapai target
  * Variasi heal, kritikal, dan batas ronde ketat
- Variasi Bot & Teks:
  * Percabangan balasan berbeda berdasarkan isi payload yang dibaca
  * Pencatatan jumlah pesan masuk dan status balasan
- Variasi Jaringan:
  * Pengujian respons berbeda dari server lokal (127.0.0.1) dan retry ringan
- Variasi File & UI (.rtson):
  * Menyusun skema objek data dan komponen body UI terpisah dari .rts

6. FILE UJI YANG SUDAH ADA DI tests/
- tests/v07_04_eskalasi_bot_game.rts : Simulasi awal bot + game loop
- tests/v07_05_terima_baca_kirim.rts  : Alur terima -> baca -> kirim/balas
- tests/v07_06_net_bot_loop.rts       : Uji bot + jaringan soket lokal
- tests/run_v07_06_net_bot.sh        : Runner server soket lokal + biner rts
- tests/v07_07_game_loop_kuat.rts      : Game loop dengan lewati & berhenti
- tests/v07_08_game_loop_variasi.rts   : Game loop variasi (heal, kritikal, bonus)
