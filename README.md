RINATURALSCRIPT DEMO (.rts)
============================

Bahasa pemrograman native AArch64 (ARM64) dengan sintaks bahasa Indonesia
natural. Kode sumber (.rts) dikompilasi langsung oleh rtsc menjadi biner
standalone ELF64 (rts_bin) tanpa VM atau interpreter.

PEMISAHAN PROYEK
- .rts  (RinaturalScript) : Logika program native, kontrol alur, jaringan
                          TCP/HTTP, alur bot, dan game loop.
- .rtson (RinaturalScript Object Notation) : Proyek terpisah (tahap lanjutan)
                          untuk objek, struktur data hierarkis, konfigurasi,
                          dan deklarasi body UI.

CARA PASANG & MENJALANKAN (TERMUX / LINUX ARM64)
1. Clone repository dan masuk ke folder proyek:
   git clone https://github.com/<USERNAME_GITHUB>/rinaturalscript-demo.git
   cd rinaturalscript-demo

2. Build compiler rtsc:
   make

3. (Opsional) Pasang rtsc ke $PREFIX/bin agar bisa dipanggil dari mana saja:
   cp rtsc $PREFIX/bin/rtsc && chmod +x $PREFIX/bin/rtsc

4. Kompilasi dan jalankan file demo .rts:
   ./rtsc tests/v07_08_game_loop_variasi.rts rts_bin && chmod +x rts_bin && ./rts_bin

KEYWORD INTI & ALUR BOT
- Variabel & Daftar : simpan $x = 10, daftar $arr = [1, 2, 3], ambil $item = $arr[$idx]
- Aritmatika        : tambah $x = 5, kurangi $x = 2
- Kontrol Alur      : ulang, jika, lainnya, lewati, berhenti, tunggu 0
- Output Layar      : tampilkan "teks", tampilkan $variabel
- Bot & Jaringan    : terima (input), baca (baca payload), kirim (kirim data),
                      unduh (ambil respons), balas (reply)

FILE UJI DI tests/
- tests/v07_04_eskalasi_bot_game.rts : Simulasi awal bot + game loop
- tests/v07_05_terima_baca_kirim.rts  : Alur terima -> baca -> kirim/balas
- tests/v07_06_net_bot_loop.rts       : Uji bot + jaringan soket lokal
- tests/run_v07_06_net_bot.sh        : Runner server soket lokal + biner rts
- tests/v07_07_game_loop_kuat.rts      : Game loop dengan lewati & berhenti
- tests/v07_08_game_loop_variasi.rts   : Game loop variasi (heal, kritikal, bonus)

Lihat panduan lengkap di INSTRUKSI_CODING.md.
