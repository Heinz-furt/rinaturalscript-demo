with open("src/gofher_arm64.c", "r") as f:
    src = f.read()

start_marker = "    /* Rutin cetak angka desimal di X19 + '\\n' ke fd=1 (stdout) via [SP] */"
end_marker = "    /* Rutin cetak string: X22 = ptr buffer, X23 = panjang byte */"

i0 = src.index(start_marker)
i1 = src.index(end_marker)

new_block = """    /* Rutin cetak angka desimal di X19 + '\\n' ke fd=1 (stdout) via stack buffer */
    bind_label(&a, lbl_print_num);
    emit(&a, enc_sub64_imm(31, 31, 32));
    emit(&a, enc_movz64(10, 10));
    emit(&a, enc_movz64(25, 0));

    int lbl_push_loop = new_label(&a);
    bind_label(&a, lbl_push_loop);
    emit(&a, enc_udiv64(11, 19, 10));
    emit(&a, enc_msub64(12, 11, 10, 19));
    emit(&a, enc_add64_imm(12, 12, 48));
    emit(&a, enc_add_sp_r64(16, 25));
    emit(&a, 0x3900020cU); // STRB W12, [X16]
    emit(&a, enc_add64_imm(25, 25, 1));
    emit(&a, enc_mov_rr64(19, 11));
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(19, 13));
    add_fixup(&a, lbl_push_loop, 1);

    int lbl_pop_loop = new_label(&a);
    int lbl_pop_done = new_label(&a);
    bind_label(&a, lbl_pop_loop);
    emit(&a, enc_movz64(14, 0));
    emit(&a, enc_cmp_rr64(25, 14));
    add_fixup(&a, lbl_pop_done, 0);
    emit(&a, enc_sub64_imm(25, 25, 1));
    emit(&a, enc_add_sp_r64(16, 25));
    emit(&a, 0x39400200U); // LDRB W0, [X16]
    emit(&a, 0x390003e0U); // STRB W0, [SP]
    emit(&a, enc_movz64(0, 1));
    emit(&a, enc_mov_rr64(1, 31));
    emit(&a, enc_movz64(2, 1));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());
    add_fixup(&a, lbl_pop_loop, -1);

    bind_label(&a, lbl_pop_done);
    emit(&a, enc_movz64(0, 10));
    emit(&a, 0x390003e0U); // STRB W0, [SP]
    emit(&a, enc_movz64(0, 1));
    emit(&a, enc_mov_rr64(1, 31));
    emit(&a, enc_movz64(2, 1));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());
    emit(&a, enc_add64_imm(31, 31, 32));
    emit(&a, 0xd65f03c0U);

"""

src = src[:i0] + new_block + src[i1:]
with open("src/gofher_arm64.c", "w") as f:
    f.write(src)
print("[OK] patch_print.py selesai.")
