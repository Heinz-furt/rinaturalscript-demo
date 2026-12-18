#include "rts_hardening.h"
#include "rtson_support.h"
#include "arm64_enc.h"
#include "elf64.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int find_or_add_var(VarSlot *vars, size_t *var_count, const char *name) {
    for (size_t i = 0; i < *var_count; i++) {
        if (strcmp(vars[i].name, name) == 0) return (int)i;
    }
    if (*var_count >= MAX_VARS) {
        fprintf(stderr, "[RinaturalScript] Maksimal variabel tercapai (%d).\n", MAX_VARS);
        exit(1);
    }
    int idx = (int)(*var_count)++;
    snprintf(vars[idx].name, sizeof(vars[idx].name), "%s", name);
    vars[idx].init_val = 0;
    return idx;
}

static int find_arr(ArrSlot *arrs, size_t arr_count, const char *name) {
    for (size_t i = 0; i < arr_count; i++) {
        if (strcmp(arrs[i].name, name) == 0) return (int)i;
    }
    return -1;
}

static int add_str_lit_ex(StrLit *strs, size_t *str_count, const char *raw_text, int append_nl, int null_term) {
    if (*str_count >= MAX_STRS) {
        fprintf(stderr, "[RinaturalScript] Maksimal literal string tercapai.\n");
        exit(1);
    }
    size_t raw_len = strlen(raw_text);
    char *buf = (char *)malloc(raw_len + 16);
    size_t out_i = 0;
    for (size_t i = 0; i < raw_len; i++) {
        if (raw_text[i] == '\\' && i + 1 < raw_len) {
            if (raw_text[i + 1] == 'n') {
                buf[out_i++] = '\n';
                i++;
                continue;
            }
            if (raw_text[i + 1] == 'r') {
                buf[out_i++] = '\r';
                i++;
                continue;
            }
            if (raw_text[i + 1] == 't') {
                buf[out_i++] = '\t';
                i++;
                continue;
            }
        }
        buf[out_i++] = raw_text[i];
    }
    if (append_nl) {
        buf[out_i++] = '\n';
    }
    size_t byte_len = out_i;
    if (null_term) {
        buf[out_i++] = '\0';
        byte_len = out_i;
    } else {
        buf[out_i] = '\0';
    }

    int idx = (int)(*str_count)++;
    strs[idx].data = buf;
    strs[idx].len = byte_len;
    strs[idx].offset_in_data = 0;
    return idx;
}

static FuncDef *find_func(FuncDef *funcs, size_t func_count, const char *name) {
    for (size_t i = 0; i < func_count; i++) {
        if (strcmp(funcs[i].name, name) == 0) return &funcs[i];
    }
    return NULL;
}

static char *ltrim(char *s);

static void desugar_rtson_line(const char *in, char *out, size_t out_sz) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", in);

    /* Alias ambil angka <k1> [dan <k2>...] dari "<file>" */
    if (strncmp(tmp, "ambil angka ", 12) == 0) {
        const char *dari = strstr(tmp + 12, " dari ");
        if (dari) {
            char keys[256] = {0}, file_buf[256] = {0}, out_vars[512] = {0};
            size_t klen = (size_t)(dari - (tmp + 12));
            if (klen >= sizeof(keys)) klen = sizeof(keys) - 1;
            memcpy(keys, tmp + 12, klen);
            snprintf(file_buf, sizeof(file_buf), "%s", dari + 6);
            char *q1 = strchr(file_buf, '"');
            char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2) {
                *q2 = '\0';
                char *save_outer = NULL;
                char *tok = strtok_r(keys, ",", &save_outer);
                int first = 1;
                while (tok) {
                    char *save_inner = NULL;
                    char *part = ltrim(tok);
                    char *sub = strtok_r(part, " ", &save_inner);
                    while (sub) {
                        if (strcmp(sub, "dan") != 0 && strcmp(sub, ",") != 0 && sub[0] != '\0') {
                            size_t cur = strlen(out_vars);
                            snprintf(out_vars + cur, sizeof(out_vars) - cur, "%s$%s", first ? "" : ", ", sub);
                            first = 0;
                        }
                        sub = strtok_r(NULL, " ", &save_inner);
                    }
                    tok = strtok_r(NULL, ",", &save_outer);
                }
                if (out_vars[0]) {
                    snprintf(out, out_sz, "muat_rtson \"%s\" -> %s", q1 + 1, out_vars);
                    return;
                }
            }
        }
    }

    /* Alias ambil teks <key> dari "<file>" */
    if (strncmp(tmp, "ambil teks ", 11) == 0) {
        const char *dari = strstr(tmp + 11, " dari ");
        if (dari) {
            char key_buf[128] = {0}, file_buf[256] = {0};
            size_t klen = (size_t)(dari - (tmp + 11));
            if (klen >= sizeof(key_buf)) klen = sizeof(key_buf) - 1;
            memcpy(key_buf, tmp + 11, klen);
            char *kend = key_buf + strlen(key_buf) - 1;
            while (kend >= key_buf && (*kend == ' ' || *kend == '\t')) *kend-- = '\0';
            snprintf(file_buf, sizeof(file_buf), "%s", dari + 6);
            char *q1 = strchr(file_buf, '"');
            char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && key_buf[0]) {
                *q2 = '\0';
                snprintf(out, out_sz, "baca_rtson_str \"%s\" -> %s ke $%s", q1 + 1, key_buf, key_buf);
                return;
            }
        }
    }

    /* Alias buat/atur <var> menjadi/sama dengan <expr> */
    if (strncmp(tmp, "buat ", 5) == 0 || strncmp(tmp, "atur ", 5) == 0) {
        char *sep = strstr(tmp + 5, " menjadi ");
        int step = 9;
        if (!sep) { sep = strstr(tmp + 5, " = "); step = 3; }
        if (sep) {
            *sep = '\0';
            char *vname = ltrim(tmp + 5);
            char *vend = vname + strlen(vname) - 1;
            while (vend >= vname && (*vend == ' ' || *vend == '\t')) *vend-- = '\0';
            const char *expr = ltrim(sep + step);
            if (vname[0] == '$') vname++;
            snprintf(out, out_sz, "simpan $%s = %s", vname, expr);
            return;
        }
    }

    /* Alias kata aritmatika & perbandingan */
    struct { const char *src; const char *dst; } rules[] = {
        {" lebih besar dari ", " > "},
        {" lebih kecil dari ", " < "},
        {" tidak sama dengan ", " != "},
        {" sama dengan ", " == "},
        {" minimal ", " >= "},
        {" maksimal ", " <= "},
        {" dikurangi ", " - "},
        {" dikali ", " * "},
        {" dibagi ", " / "},
        {" ditambah ", " + "}
    };
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", tmp);
    for (size_t r = 0; r < sizeof(rules) / sizeof(rules[0]); r++) {
        char next[1024] = {0};
        char *cur = buf, *hit;
        size_t slen = strlen(rules[r].src), dlen = strlen(rules[r].dst);
        while ((hit = strstr(cur, rules[r].src)) != NULL) {
            size_t n = (size_t)(hit - cur);
            if (strlen(next) + n + dlen >= sizeof(next)) break;
            strncat(next, cur, n);
            strcat(next, rules[r].dst);
            cur = hit + slen;
        }
        strncat(next, cur, sizeof(next) - strlen(next) - 1);
        snprintf(buf, sizeof(buf), "%s", next);
    }
    snprintf(out, out_sz, "%s", buf);
}

static int has_rts_ext(const char *p) {
    size_t n = strlen(p);
    return n >= 4 && strcmp(p + n - 4, ".rts") == 0;
}

static char *ltrim(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    return s;
}

static void rtrim(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = '\0';
    }
}

static void emit_var_addr(Asm *a, uint32_t addr_reg, int idx) {
    uint16_t byte_off = (uint16_t)(idx * 8);
    if (byte_off == 0) {
        emit(a, enc_mov_rr64(addr_reg, 20));
    } else {
        emit(a, enc_add64_imm(addr_reg, 20, byte_off));
    }
}

static void emit_operand_to_reg(Asm *a, const char *tok, uint32_t rd, VarSlot *vars, size_t *var_count) {
    while (*tok == ' ' || *tok == '\t') tok++;
    int neg = 0;
    if (*tok == '!') {
        neg = 1;
        tok++;
        while (*tok == ' ' || *tok == '\t') tok++;
    }
    if (tok[0] == '$') {
        char vname[64] = {0};
        size_t k = 0;
        tok++;
        while (tok[k] && (isalnum((unsigned char)tok[k]) || tok[k] == '_') && k < 63) {
            vname[k] = tok[k];
            k++;
        }
        vname[k] = '\0';
        int idx = find_or_add_var(vars, var_count, vname);
        emit_var_addr(a, 16, idx);
        emit(a, enc_ldr64_base(rd, 16));
    } else {
        long long num = strtoll(tok, NULL, 10);
        emit_load_i64(a, rd, (int64_t)num);
    }
    if (neg) {
        emit(a, enc_cmp_rr64(rd, 31));
        emit(a, 0x9a9f07e0U | (rd & 0x1fU));
    }
}

static void emit_call_to_reg0(Asm *a, FuncDef *fn, const char *args_str, VarSlot *vars, size_t *var_count, CallSite *calls, size_t *call_count) {
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", args_str);
    char *argv_tok[MAX_PARAMS] = {0};
    int argc_n = 0;

    char *saveptr = NULL;
    char *tok = strtok_r(copy, ",", &saveptr);
    while (tok && argc_n < MAX_PARAMS) {
        argv_tok[argc_n++] = ltrim(tok);
        tok = strtok_r(NULL, ",", &saveptr);
    }

    for (int i = 0; i < argc_n && i < fn->param_count; i++) {
        emit_operand_to_reg(a, argv_tok[i], (uint32_t)i, vars, var_count);
    }

    size_t adr_idx = a->count;
    emit(a, 0xd503201fU);
    size_t b_idx = a->count;
    emit(a, 0xd503201fU);
    if (*call_count < 1024) {
        calls[(*call_count)++] = (CallSite){
            .adr_insn_idx = adr_idx,
            .b_insn_idx = b_idx,
            .target_label = fn->start_label
        };
    }
}

static int invert_cond(const char *op) {
    if (strcmp(op, "==") == 0) return 1;
    if (strcmp(op, "!=") == 0) return 0;
    if (strcmp(op, "<")  == 0) return 10;
    if (strcmp(op, "<=") == 0) return 12;
    if (strcmp(op, ">")  == 0) return 13;
    if (strcmp(op, ">=") == 0) return 11;
    return -1;
}

typedef enum {
    BLK_IF,
    BLK_LOOP,
    BLK_FUNC,
    BLK_TRY
} BlockKind;

typedef struct {
    BlockKind kind;
    int block_indent;
    int start_label;
    int end_label;
    int else_label;
    int has_else;
    int func_idx;
} BlockFrame;

static void close_blocks(Asm *a, BlockFrame *stack, int *sp, int cur_indent, FuncDef *funcs) {
    while (*sp > 0 && cur_indent <= stack[*sp - 1].block_indent) {
        BlockFrame f = stack[--(*sp)];
        if (f.kind == BLK_IF || f.kind == BLK_TRY) {
            if (!f.has_else) {
                bind_label(a, f.else_label);
            }
            bind_label(a, f.end_label);
        } else if (f.kind == BLK_LOOP) {
            add_fixup(a, f.start_label, -1);
            bind_label(a, f.end_label);
        } else if (f.kind == BLK_FUNC) {
            emit(a, enc_movz64(0, 0));
            emit(a, enc_ldp_fp_lr_post());
            emit(a, 0xd65f03c0U);
            bind_label(a, funcs[f.func_idx].end_label);
        }
    }
}

static int is_known_extension_stmt(const char *p) {
    static const char *prefixes[] = {
        "klik", "ketik", "tekan", "buka", "tutup",
        "jalankan", "hasilkan", "hapus", "kosongkan", "cek",
        "gabung", "pisah", "lepas", "geser", "cari_gambar",
        "baca_layar", "fokus", "terima", "balas",
        "baca", "unggah", "izin", "catat",
        "tanya_ai", "normalisasi", "ringkas", "klasifikasi",
        "rencanakan", "ingat", "lupakan", "peringatan", "gagal",
        "dapatkan", "kirim_api", "ambil_api", "log"
    };
    size_t n = sizeof(prefixes) / sizeof(prefixes[0]);
    for (size_t i = 0; i < n; i++) {
        size_t plen = strlen(prefixes[i]);
        if (strncmp(p, prefixes[i], plen) == 0 &&
            (p[plen] == '\0' || p[plen] == ' ' || p[plen] == '(' || p[plen] == ':')) {
            return 1;
        }
    }
    return 0;
}

/* Helper parse IPv4 string (X21) -> uint32_t little-endian/network di X9 */
static void emit_parse_ipv4_x21_to_x9(Asm *a) {
    // X21 = ptr string IPv4 (misal "127.0.0.1")
    // X9  = oktet saat ini, X10 = hasil 32-bit, X11 = shift bit (0, 8, 16, 24), X13 = index byte
    emit(a, enc_movz64(10, 0));
    emit(a, enc_movz64(11, 0));
    emit(a, enc_movz64(9, 0));
    emit(a, enc_movz64(13, 0));

    int lbl_loop = new_label(a);
    int lbl_dot = new_label(a);
    int lbl_done = new_label(a);

    bind_label(a, lbl_loop);
    emit(a, enc_add_rrr64(16, 21, 13));
    emit(a, 0x3940020cU); // ldrb w12, [x16]

    // Jika byte == 0 (akhir string), lompat ke lbl_done
    emit(a, enc_movz64(14, 0));
    emit(a, enc_cmp_rr64(12, 14));
    add_fixup(a, lbl_done, 0);

    // Jika byte == '.' (46), lompat ke lbl_dot
    emit(a, enc_movz64(14, 46));
    emit(a, enc_cmp_rr64(12, 14));
    add_fixup(a, lbl_dot, 0);

    // Digit: X9 = X9 * 10 + (X12 - 48)
    emit(a, enc_sub64_imm(12, 12, 48));
    emit(a, enc_movz64(15, 10));
    emit(a, enc_mul_rrr64(9, 9, 15));
    emit(a, enc_add_rrr64(9, 9, 12));
    emit(a, enc_add64_imm(13, 13, 1));
    add_fixup(a, lbl_loop, -1);

    // Saat ketemu '.': geser oktet X9 ke posisi bit X11 lalu OR ke X10
    bind_label(a, lbl_dot);
    emit(a, enc_movz64(14, 0));
    emit(a, enc_cmp_rr64(11, 14));
    int lbl_s0 = new_label(a);
    int lbl_s1 = new_label(a);
    int lbl_s2 = new_label(a);
    int lbl_shift_done = new_label(a);
    add_fixup(a, lbl_s0, 0);

    emit(a, enc_movz64(14, 8));
    emit(a, enc_cmp_rr64(11, 14));
    add_fixup(a, lbl_s1, 0);

    emit(a, enc_movz64(14, 16));
    emit(a, enc_cmp_rr64(11, 14));
    add_fixup(a, lbl_s2, 0);

    // X11 == 24
    emit(a, enc_lsl64_imm(14, 9, 24));
    add_fixup(a, lbl_shift_done, -1);

    bind_label(a, lbl_s0);
    emit(a, enc_lsl64_imm(14, 9, 0));
    add_fixup(a, lbl_shift_done, -1);

    bind_label(a, lbl_s1);
    emit(a, enc_lsl64_imm(14, 9, 8));
    add_fixup(a, lbl_shift_done, -1);

    bind_label(a, lbl_s2);
    emit(a, enc_lsl64_imm(14, 9, 16));

    bind_label(a, lbl_shift_done);
    emit(a, enc_orr_rrr64(10, 10, 14));
    emit(a, enc_movz64(9, 0));
    emit(a, enc_add64_imm(11, 11, 8));
    emit(a, enc_add64_imm(13, 13, 1));
    add_fixup(a, lbl_loop, -1);

    // Selesai: masukkan oktet terakhir (X9) di X11 (24) ke X10
    bind_label(a, lbl_done);
    emit(a, enc_lsl64_imm(14, 9, 24));
    emit(a, enc_orr_rrr64(10, 10, 14));
    emit(a, enc_mov_rr64(9, 10));
}

typedef struct {
    char name[64];
    char val[512];
} RtsonStrVar;

static RtsonStrVar rtson_str_vars[64];
static int rtson_str_var_count = 0;

static int rtson_find_str_var(const char *name) {
    for (int i = 0; i < rtson_str_var_count; i++) {
        if (strcmp(rtson_str_vars[i].name, name) == 0) return i;
    }
    return -1;
}

static int rtson_lookup_str(const char *path, const char *key, char *out_val, size_t out_sz) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "[RinaturalScript][RTSON] Gagal membuka file string: %s\n", path);
        return 0;
    }
    char line[1024];
    size_t klen = strlen(key);
    while (fgets(line, sizeof(line), f)) {
        char *c = strchr(line, ':');
        if (!c) continue;
        *c = '\0';
        char *k = line;
        while (*k == ' ' || *k == '\t' || *k == '{' || *k == '}' || *k == '"') k++;
        char *kend = k + strlen(k);
        while (kend > k && (kend[-1] == ' ' || kend[-1] == '\t' || kend[-1] == '\r' || kend[-1] == '\n' || kend[-1] == '"')) kend--;
        *kend = '\0';
        if ((size_t)(kend - k) == klen && strncmp(k, key, klen) == 0) {
            char *q1 = strchr(c + 1, '"');
            if (!q1) continue;
            q1++;
            char *q2 = strrchr(q1, '"');
            if (!q2 || q2 < q1) continue;
            size_t n = (size_t)(q2 - q1);
            if (n >= out_sz) n = out_sz - 1;
            memcpy(out_val, q1, n);
            out_val[n] = '\0';
            fclose(f);
            return 1;
        }
    }
    fclose(f);
    return 0;
}

static int rtson_lookup_int(const char *path, const char *key, long long *out_val) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "[RinaturalScript][RTSON] Gagal membuka file angka: %s\n", path);
        return 0;
    }
    char line[512];
    size_t klen = strlen(key);
    while (fgets(line, sizeof(line), f)) {
        char *c = strchr(line, ':');
        if (!c) continue;
        *c = '\0';
        char *k = line;
        while (*k == ' ' || *k == '\t' || *k == '{' || *k == '}' || *k == '"') k++;
        char *kend = k + strlen(k);
        while (kend > k && (kend[-1] == ' ' || kend[-1] == '\t' || kend[-1] == '\r' || kend[-1] == '\n' || kend[-1] == '"')) kend--;
        *kend = '\0';
        if ((size_t)(kend - k) == klen && strncmp(k, key, klen) == 0) {
            char *v = c + 1;
            while (*v == ' ' || *v == '\t') v++;
            char *endp = NULL;
            long long val = strtoll(v, &endp, 10);
            if (endp != v) {
                *out_val = val;
                fclose(f);
                return 1;
            }
        }
    }
    fclose(f);
    return 0;
}

int main(int argc, char **argv) {
    const char *ui_rtson_path = NULL;
    const char *ui_json_out = NULL;
    RtsUiConfig rts_ui_cfg;
    rts_ui_config_defaults(&rts_ui_cfg);
    {
        int out_argc = 1;
        for (int ai = 1; ai < argc; ai++) {
            if (strcmp(argv[ai], "--ui-rtson") == 0 && ai + 1 < argc) {
                ui_rtson_path = argv[++ai];
            } else if (strcmp(argv[ai], "--ui-json") == 0 && ai + 1 < argc) {
                ui_json_out = argv[++ai];
            } else {
                argv[out_argc++] = argv[ai];
            }
        }
        argv[out_argc] = NULL;
        argc = out_argc;
    }
    if (ui_rtson_path) {
        rts_load_rtson_optional(ui_rtson_path, &rts_ui_cfg);
    }
    if (ui_json_out) {
        rts_export_ui_json(ui_json_out, &rts_ui_cfg);
    }

    const char *in_path = (argc >= 2) ? argv[1] : "tests/v07_00_net_test.rts";
    const char *out_path = (argc >= 3) ? argv[2] : "rts_bin";

    if (!has_rts_ext(in_path)) {
        fprintf(stderr, "[RinaturalScript] Error: File wajib berekstensi .rts: %s\n", in_path);
        return 1;
    }

    FILE *fp = fopen(in_path, "rb");
    if (!fp) {
        perror("[RinaturalScript] Gagal membuka file .rts");
        return 1;
    }

    char lines[1024][1024];
    size_t nlines = 0;
    while (nlines < 1024 && fgets(lines[nlines], sizeof(lines[nlines]), fp)) {
        rtrim(lines[nlines]);
        nlines++;
    }
    fclose(fp);

    VarSlot vars[MAX_VARS];
    size_t var_count = 0;

    ArrSlot arrs[MAX_ARRS];
    size_t arr_count = 0;

    FuncDef funcs[MAX_FUNCS];
    size_t func_count = 0;

    StrLit strs[MAX_STRS];
    size_t str_count = 0;

    Asm a;
    asm_init(&a);

    int lbl_vars_ptr = new_label(&a);
    int lbl_print_num = new_label(&a);
    int lbl_print_str = new_label(&a);
    int lbl_file_write = new_label(&a);
    int lbl_file_read = new_label(&a);
    int lbl_sleep_sec = new_label(&a);
    int lbl_net_get = new_label(&a);
    int lbl_net_send = new_label(&a);
    int lbl_after_helper = new_label(&a);

    add_fixup(&a, lbl_vars_ptr, -2);
    add_fixup(&a, lbl_after_helper, -1);

    /* Rutin cetak angka desimal bertanda (X19) + '\n' ke stdout (fd=1) */
    bind_label(&a, lbl_print_num);
    emit(&a, enc_sub64_imm(31, 31, 32));
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(19, 13));
    int lbl_not_neg = new_label(&a);
    add_fixup(&a, lbl_not_neg, 10);

    emit(&a, enc_neg64(19, 19));
    emit(&a, enc_movz64(0, 45));
    emit(&a, 0x390003e0U);
    emit(&a, enc_movz64(0, 1));
    emit(&a, enc_add64_imm(1, 31, 0));
    emit(&a, enc_movz64(2, 1));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());

    bind_label(&a, lbl_not_neg);
    emit(&a, enc_movz64(10, 10));
    emit(&a, enc_movz64(25, 0));

    int lbl_push_loop = new_label(&a);
    bind_label(&a, lbl_push_loop);
    emit(&a, enc_udiv64(11, 19, 10));
    emit(&a, enc_msub64(12, 11, 10, 19));
    emit(&a, enc_add64_imm(12, 12, 48));
    emit(&a, enc_add_sp_r64(16, 25));
    emit(&a, 0x3900020cU);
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
    emit(&a, 0x39400200U);
    emit(&a, enc_add64_imm(16, 31, 24));
    emit(&a, 0x39000200U);
    emit(&a, enc_movz64(0, 1));
    emit(&a, enc_add64_imm(1, 31, 24));
    emit(&a, enc_movz64(2, 1));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());
    add_fixup(&a, lbl_pop_loop, -1);

    bind_label(&a, lbl_pop_done);
    emit(&a, enc_movz64(0, 10));
    emit(&a, 0x390003e0U);
    emit(&a, enc_movz64(0, 1));
    emit(&a, enc_add64_imm(1, 31, 0));
    emit(&a, enc_movz64(2, 1));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());
    emit(&a, enc_add64_imm(31, 31, 32));
    emit(&a, 0xd65f03c0U);

    /* Rutin cetak string: X22 = ptr buffer, X23 = panjang byte */
    bind_label(&a, lbl_print_str);
    emit(&a, enc_movz64(0, 1));
    emit(&a, enc_mov_rr64(1, 22));
    emit(&a, enc_mov_rr64(2, 23));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());
    emit(&a, 0xd65f03c0U);

    /* Rutin tulis file: X21 = path, X22 = data ptr, X23 = len */
    bind_label(&a, lbl_file_write);
    emit(&a, enc_stp_fp_lr_pre());
    emit(&a, enc_sub64_imm(31, 31, 16));
    emit(&a, enc_str64_base(22, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_str64_base(23, 16));

    emit_load_i64(&a, 0, -100);
    emit(&a, enc_mov_rr64(1, 21));
    emit(&a, enc_movz64(2, 0x241));
    emit(&a, enc_movz64(3, 0x1a4));
    emit(&a, enc_movz64(8, 56));
    emit(&a, enc_svc0());

    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(0, 13));
    int lbl_fw_fail = new_label(&a);
    add_fixup(&a, lbl_fw_fail, 11);

    emit(&a, enc_mov_rr64(9, 0));
    emit(&a, enc_ldr64_base(1, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_ldr64_base(2, 16));
    emit(&a, enc_mov_rr64(0, 9));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());

    emit(&a, enc_mov_rr64(0, 9));
    emit(&a, enc_movz64(8, 57));
    emit(&a, enc_svc0());

    bind_label(&a, lbl_fw_fail);
    emit(&a, enc_add64_imm(31, 31, 16));
    emit(&a, enc_ldp_fp_lr_post());
    emit(&a, 0xd65f03c0U);

    /* Rutin baca file: X21 = path, X22 = dst buf, X23 = max len -> X0 = byte dibaca */
    bind_label(&a, lbl_file_read);
    emit(&a, enc_stp_fp_lr_pre());
    emit(&a, enc_sub64_imm(31, 31, 16));
    emit(&a, enc_str64_base(22, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_str64_base(23, 16));

    emit_load_i64(&a, 0, -100);
    emit(&a, enc_mov_rr64(1, 21));
    emit(&a, enc_movz64(2, 0));
    emit(&a, enc_movz64(3, 0));
    emit(&a, enc_movz64(8, 56));
    emit(&a, enc_svc0());

    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(0, 13));
    int lbl_fr_fail = new_label(&a);
    add_fixup(&a, lbl_fr_fail, 11);

    emit(&a, enc_mov_rr64(9, 0));
    emit(&a, enc_ldr64_base(1, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_ldr64_base(2, 16));
    emit(&a, enc_mov_rr64(0, 9));
    emit(&a, enc_movz64(8, 63));
    emit(&a, enc_svc0());
    emit(&a, enc_mov_rr64(10, 0));

    emit(&a, enc_mov_rr64(0, 9));
    emit(&a, enc_movz64(8, 57));
    emit(&a, enc_svc0());
    emit(&a, enc_mov_rr64(0, 10));

    bind_label(&a, lbl_fr_fail);
    emit(&a, enc_add64_imm(31, 31, 16));
    emit(&a, enc_ldp_fp_lr_post());
    emit(&a, 0xd65f03c0U);

    /* Rutin tunggu X19 detik: nanosleep(&req, NULL) -> syscall 101 */
    bind_label(&a, lbl_sleep_sec);
    emit(&a, enc_sub64_imm(31, 31, 16));
    emit(&a, enc_str64_base(19, 31));
    emit(&a, enc_movz64(9, 0));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_str64_base(9, 16));
    emit(&a, enc_add64_imm(0, 31, 0));
    emit(&a, enc_movz64(1, 0));
    emit(&a, enc_movz64(8, 101));
    emit(&a, enc_svc0());
    emit(&a, enc_add64_imm(31, 31, 16));
    emit(&a, 0xd65f03c0U);

    /* Rutin kirim data TCP ke IPv4 (X21), port (X19), payload (X22, len X23) -> X0 = byte terkirim atau -1 */
    bind_label(&a, lbl_net_send);
    emit(&a, enc_stp_fp_lr_pre());
    emit(&a, enc_sub64_imm(31, 31, 32));
    emit(&a, enc_str64_base(22, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_str64_base(23, 16));

    // socket(AF_INET=2, SOCK_STREAM=1, 0) -> syscall 198
    emit(&a, enc_movz64(0, 2));
    emit(&a, enc_movz64(1, 1));
    emit(&a, enc_movz64(2, 0));
    emit(&a, enc_movz64(8, 198));
    emit(&a, enc_svc0());
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(0, 13));
    int lbl_ns_err = new_label(&a);
    add_fixup(&a, lbl_ns_err, 11);
    emit(&a, enc_mov_rr64(26, 0)); // fd di X26

    // Kosongkan 16 byte sockaddr_in di [sp+16..31]
    emit(&a, enc_movz64(9, 0));
    emit(&a, enc_add64_imm(16, 31, 16));
    emit(&a, enc_str64_base(9, 16));
    emit(&a, enc_add64_imm(16, 31, 24));
    emit(&a, enc_str64_base(9, 16));

    // sin_family = AF_INET (2) di [sp+16]
    emit(&a, enc_movz64(9, 2));
    emit(&a, enc_add64_imm(16, 31, 16));
    emit(&a, 0x79000209U); // strh w9, [x16]

    // sin_port big-endian di [sp+18]
    emit(&a, enc_movz64(14, 0xff));
    emit(&a, enc_and_rrr64(10, 19, 14));
    emit(&a, enc_lsl64_imm(10, 10, 8));
    emit(&a, enc_movz64(11, 256));
    emit(&a, enc_udiv64(12, 19, 11));
    emit(&a, enc_and_rrr64(12, 12, 14));
    emit(&a, enc_orr_rrr64(10, 10, 12));
    emit(&a, enc_add64_imm(16, 31, 18));
    emit(&a, 0x7900020aU); // strh w10, [x16]

    // sin_addr = 127.0.0.1 (0x0100007f) di [sp+20]
    emit_parse_ipv4_x21_to_x9(&a);
    emit(&a, enc_add64_imm(16, 31, 20));
    emit(&a, 0xb9000209U); // str w9, [x16]

    // connect(fd, &sa, 16) -> syscall 203
    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_add64_imm(1, 31, 16));
    emit(&a, enc_movz64(2, 16));
    emit(&a, enc_movz64(8, 203));
    emit(&a, enc_svc0());
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(0, 13));
    int lbl_ns_conn_err = new_label(&a);
    add_fixup(&a, lbl_ns_conn_err, 11);

    // sendto(fd, buf, len, 0, NULL, 0) -> syscall 206
    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_ldr64_base(1, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_ldr64_base(2, 16));
    emit(&a, enc_movz64(3, 0));
    emit(&a, enc_movz64(4, 0));
    emit(&a, enc_movz64(5, 0));
    emit(&a, enc_movz64(8, 206));
    emit(&a, enc_svc0());
    emit(&a, enc_mov_rr64(27, 0)); // bytes sent

    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_movz64(8, 57)); // close
    emit(&a, enc_svc0());
    emit(&a, enc_mov_rr64(0, 27));
    int lbl_ns_end = new_label(&a);
    add_fixup(&a, lbl_ns_end, -1);

    bind_label(&a, lbl_ns_conn_err);
    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_movz64(8, 57));
    emit(&a, enc_svc0());

    bind_label(&a, lbl_ns_err);
    emit_load_i64(&a, 0, -1);

    bind_label(&a, lbl_ns_end);
    emit(&a, enc_add64_imm(31, 31, 32));
    emit(&a, enc_ldp_fp_lr_post());
    emit(&a, 0xd65f03c0U);

    /* Rutin unduh HTTP GET sederhana: IPv4 di X21, port di X19, req (X22, len X23), buf (X24, cap X25) */
    bind_label(&a, lbl_net_get);
    emit(&a, enc_stp_fp_lr_pre());
    emit(&a, enc_sub64_imm(31, 31, 32));
    emit(&a, enc_str64_base(22, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_str64_base(23, 16));

    emit(&a, enc_movz64(0, 2));
    emit(&a, enc_movz64(1, 1));
    emit(&a, enc_movz64(2, 0));
    emit(&a, enc_movz64(8, 198));
    emit(&a, enc_svc0());
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(0, 13));
    int lbl_ng_err = new_label(&a);
    add_fixup(&a, lbl_ng_err, 11);
    emit(&a, enc_mov_rr64(26, 0));

    emit(&a, enc_movz64(9, 0));
    emit(&a, enc_add64_imm(16, 31, 16));
    emit(&a, enc_str64_base(9, 16));
    emit(&a, enc_add64_imm(16, 31, 24));
    emit(&a, enc_str64_base(9, 16));

    emit(&a, enc_movz64(9, 2));
    emit(&a, enc_add64_imm(16, 31, 16));
    emit(&a, 0x79000209U);

    emit(&a, enc_movz64(14, 0xff));
    emit(&a, enc_and_rrr64(10, 19, 14));
    emit(&a, enc_lsl64_imm(10, 10, 8));
    emit(&a, enc_movz64(11, 256));
    emit(&a, enc_udiv64(12, 19, 11));
    emit(&a, enc_and_rrr64(12, 12, 14));
    emit(&a, enc_orr_rrr64(10, 10, 12));
    emit(&a, enc_add64_imm(16, 31, 18));
    emit(&a, 0x7900020aU);

    emit_parse_ipv4_x21_to_x9(&a);
    emit(&a, enc_add64_imm(16, 31, 20));
    emit(&a, 0xb9000209U); // str w9, [x16]

    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_add64_imm(1, 31, 16));
    emit(&a, enc_movz64(2, 16));
    emit(&a, enc_movz64(8, 203));
    emit(&a, enc_svc0());
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(0, 13));
    int lbl_ng_conn_err = new_label(&a);
    add_fixup(&a, lbl_ng_conn_err, 11);

    // sendto request
    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_ldr64_base(1, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_ldr64_base(2, 16));
    emit(&a, enc_movz64(3, 0));
    emit(&a, enc_movz64(4, 0));
    emit(&a, enc_movz64(5, 0));
    emit(&a, enc_movz64(8, 206));
    emit(&a, enc_svc0());

    // recvfrom(fd, buf=X24, cap=X25, 0, NULL, NULL) -> syscall 207
    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_mov_rr64(1, 24));
    emit(&a, enc_mov_rr64(2, 25));
    emit(&a, enc_movz64(3, 0));
    emit(&a, enc_movz64(4, 0));
    emit(&a, enc_movz64(5, 0));
    emit(&a, enc_movz64(8, 207));
    emit(&a, enc_svc0());
    emit(&a, enc_mov_rr64(27, 0));

    // Cari pemisah HTTP header & body (\r\n\r\n = 13, 10, 13, 10) di [X24..X24+X27]
    // X12 = idx scan, X1 = start body (default X24), X2 = panjang body (default X27)
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(27, 13));
    int lbl_ng_close = new_label(&a);
    add_fixup(&a, lbl_ng_close, 13); // LE

    emit(&a, enc_mov_rr64(1, 24));
    emit(&a, enc_mov_rr64(2, 27));
    emit(&a, enc_movz64(12, 0));
    int lbl_hdr_scan = new_label(&a);
    int lbl_hdr_found = new_label(&a);
    int lbl_hdr_done = new_label(&a);
    bind_label(&a, lbl_hdr_scan);

    emit(&a, enc_add64_imm(14, 12, 3));
    emit(&a, enc_cmp_rr64(14, 27));
    add_fixup(&a, lbl_hdr_done, 10); // GE -> tidak ada \r\n\r\n, cetak semua

    // Cek 4 byte: '\r'(13), '\n'(10), '\r'(13), '\n'(10)
    emit(&a, enc_add_rrr64(16, 24, 12));
    emit(&a, 0x39400209U); // ldrb w9, [x16]
    emit(&a, enc_movz64(15, 13));
    emit(&a, enc_cmp_rr64(9, 15));
    int lbl_hdr_next = new_label(&a);
    add_fixup(&a, lbl_hdr_next, 1); // NE

    emit(&a, enc_add64_imm(16, 16, 1));
    emit(&a, 0x39400209U);
    emit(&a, enc_movz64(15, 10));
    emit(&a, enc_cmp_rr64(9, 15));
    add_fixup(&a, lbl_hdr_next, 1);

    emit(&a, enc_add64_imm(16, 16, 1));
    emit(&a, 0x39400209U);
    emit(&a, enc_movz64(15, 13));
    emit(&a, enc_cmp_rr64(9, 15));
    add_fixup(&a, lbl_hdr_next, 1);

    emit(&a, enc_add64_imm(16, 16, 1));
    emit(&a, 0x39400209U);
    emit(&a, enc_movz64(15, 10));
    emit(&a, enc_cmp_rr64(9, 15));
    add_fixup(&a, lbl_hdr_next, 1);

    add_fixup(&a, lbl_hdr_found, -1);

    bind_label(&a, lbl_hdr_next);
    emit(&a, enc_add64_imm(12, 12, 1));
    add_fixup(&a, lbl_hdr_scan, -1);

    bind_label(&a, lbl_hdr_found);
    // Body mulai di X24 + X12 + 4
    emit(&a, enc_add64_imm(14, 12, 4));
    emit(&a, enc_add_rrr64(1, 24, 14));
    emit(&a, enc_sub_rrr64(2, 27, 14));
    // Update X27 menjadi panjang body agar nilai balik $recv_n merefleksikan panjang body
    emit(&a, enc_mov_rr64(27, 2));

    bind_label(&a, lbl_hdr_done);
    emit(&a, enc_movz64(0, 1));
    emit(&a, enc_mov_rr64(8, 64));
    emit(&a, enc_svc0());

    bind_label(&a, lbl_ng_close);
    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_movz64(8, 57));
    emit(&a, enc_svc0());
    emit(&a, enc_mov_rr64(0, 27));
    int lbl_ng_end = new_label(&a);
    add_fixup(&a, lbl_ng_end, -1);

    bind_label(&a, lbl_ng_conn_err);
    emit(&a, enc_mov_rr64(0, 26));
    emit(&a, enc_movz64(8, 57));
    emit(&a, enc_svc0());

    bind_label(&a, lbl_ng_err);
    emit_load_i64(&a, 0, -1);

    bind_label(&a, lbl_ng_end);
    emit(&a, enc_add64_imm(31, 31, 32));
    emit(&a, enc_ldp_fp_lr_post());
    emit(&a, 0xd65f03c0U);

    bind_label(&a, lbl_after_helper);
    (void)emit_parse_ipv4_x21_to_x9;

    BlockFrame blk_stack[64];
    int blk_sp = 0;

    CallSite print_num_calls[512];
    size_t print_num_count = 0;

    DataRefSite print_str_calls[512];
    size_t print_str_count = 0;

    FileWriteSite file_write_calls[256];
    size_t file_write_count = 0;

    FileReadSite file_read_calls[256];
    size_t file_read_count = 0;

    NetGetSite net_get_calls[128];
    size_t net_get_count = 0;

    NetSendSite net_send_calls[128];
    size_t net_send_count = 0;

    size_t read_pool_cursor = 0;

    DataRefSite arr_refs[1024];
    size_t arr_ref_count = 0;

    CallSite fn_calls[1024];
    size_t fn_call_count = 0;

    for (size_t i = 0; i < nlines; i++) {
        char *raw = lines[i];
        int indent = 0;
        while (raw[indent] == ' ') indent++;
        char *p = ltrim(raw);
			char desugared[1024] = {0};
			desugar_rtson_line(p, desugared, sizeof(desugared));
			p = desugared;
        if (*p == '\0' || *p == '#') continue;
        if (strncmp(p, "//", 2) == 0 || strncmp(p, "/*", 2) == 0) continue;

        if (strncmp(p, "lainnya:", 8) == 0 && blk_sp > 0 && indent == blk_stack[blk_sp - 1].block_indent) {
            BlockFrame *f = &blk_stack[blk_sp - 1];
            add_fixup(&a, f->end_label, -1);
            bind_label(&a, f->else_label);
            f->has_else = 1;
            continue;
        }

        char lhs[64], op[8], rhs[64];
        if (sscanf(p, "atau_jika %63s %7s %63[^:]:", lhs, op, rhs) == 3 &&
            blk_sp > 0 && blk_stack[blk_sp - 1].kind == BLK_IF && indent == blk_stack[blk_sp - 1].block_indent) {
            BlockFrame *f = &blk_stack[blk_sp - 1];
            add_fixup(&a, f->end_label, -1);
            bind_label(&a, f->else_label);
            emit_operand_to_reg(&a, lhs, 9, vars, &var_count);
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_cmp_rr64(9, 10));
            int inv = invert_cond(op);
            if (inv < 0) inv = 1;
            int next_else = new_label(&a);
            add_fixup(&a, next_else, inv);
            f->else_label = next_else;
            f->has_else = 0;
            continue;
        }

        close_blocks(&a, blk_stack, &blk_sp, indent, funcs);

        char vname[64], aname[64], fname[64], args_buf[256], str_buf[512], items_buf[512], idx_tok[64], val_tok[64];
        char fpath_buf[256], fdata_buf[512], ea[64], eb[64], op_str[8];
        char ip_buf[64], port_tok[64], msg_buf[512];
        long long num = 0;

        if (sscanf(p, "unduh \"%63[^\"]\", %63[^,], $%63s", ip_buf, port_tok, vname) == 3) {
            int ip_sidx = add_str_lit_ex(strs, &str_count, ip_buf, 0, 1);
            char req_default[512];
            snprintf(req_default, sizeof(req_default), "GET / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", ip_buf);
            int req_sidx = add_str_lit_ex(strs, &str_count, req_default, 0, 0);
            int vidx = find_or_add_var(vars, &var_count, vname);

            size_t cap = 1024;
            size_t pool_off = read_pool_cursor;
            read_pool_cursor += (cap + 15U) & ~15ULL;

            emit_operand_to_reg(&a, port_tok, 19, vars, &var_count);
            size_t adr_ip = a.count; emit(&a, 0xd503201fU);
            size_t adr_req = a.count; emit(&a, 0xd503201fU);
            size_t mov_rl = a.count; emit(&a, 0xd503201fU);
            size_t adr_buf = a.count; emit(&a, 0xd503201fU);
            size_t mov_bc = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            emit(&a, enc_mov_rr64(19, 0));
            emit_var_addr(&a, 16, vidx);
            emit(&a, enc_str64_base(19, 16));

            if (net_get_count < 128) {
                net_get_calls[net_get_count++] = (NetGetSite){
                    .adr_ip_idx = adr_ip,
                    .adr_req_idx = adr_req,
                    .mov_req_len_idx = mov_rl,
                    .adr_buf_idx = adr_buf,
                    .mov_buf_cap_idx = mov_bc,
                    .adr_lr_idx = adr_lr,
                    .b_idx = b_idx,
                    .ip_sidx = ip_sidx,
                    .req_sidx = req_sidx,
                    .buf_offset = (int)pool_off,
                    .buf_cap = cap,
                    .target_label = lbl_net_get
                };
            }
        } else if (strncmp(p, "kirim ", 6) == 0 && ({
            int ok = 0;
            const char *q = p + 6;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '"') {
                q++;
                size_t ii = 0;
                while (*q && *q != '"' && ii < sizeof(ip_buf) - 1) ip_buf[ii++] = *q++;
                ip_buf[ii] = '\0';
                if (*q == '"') {
                    q++;
                    while (*q == ' ' || *q == '\t' || *q == ',') q++;
                    size_t pi = 0;
                    while (*q && *q != ',' && pi < sizeof(port_tok) - 1) port_tok[pi++] = *q++;
                    port_tok[pi] = '\0';
                    rtrim(port_tok);
                    if (*q == ',') {
                        q++;
                        while (*q == ' ' || *q == '\t') q++;
                        if (*q == '"') {
                            q++;
                            size_t mi = 0;
                            while (*q && mi < sizeof(msg_buf) - 1) {
                                if (*q == '\\' && q[1] != '\0') {
                                    msg_buf[mi++] = *q++;
                                    msg_buf[mi++] = *q++;
                                    continue;
                                }
                                if (*q == '"') break;
                                msg_buf[mi++] = *q++;
                            }
                            msg_buf[mi] = '\0';
                            if (*q == '"') {
                                q++;
                                while (*q == ' ' || *q == '\t' || *q == ',') q++;
                                if (*q == '$') {
                                    q++;
                                    size_t vi = 0;
                                    while (*q && (isalnum((unsigned char)*q) || *q == '_') && vi < sizeof(vname) - 1) {
                                        vname[vi++] = *q++;
                                    }
                                    vname[vi] = '\0';
                                    if (vi > 0) ok = 1;
                                }
                            }
                        }
                    }
                }
            }
            ok;
        })) {
            int ip_sidx = add_str_lit_ex(strs, &str_count, ip_buf, 0, 1);
            int msg_sidx = add_str_lit_ex(strs, &str_count, msg_buf, 0, 0);
            int vidx = find_or_add_var(vars, &var_count, vname);

            emit_operand_to_reg(&a, port_tok, 19, vars, &var_count);
            size_t adr_ip = a.count; emit(&a, 0xd503201fU);
            size_t adr_msg = a.count; emit(&a, 0xd503201fU);
            size_t mov_ml = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            emit(&a, enc_mov_rr64(19, 0));
            emit_var_addr(&a, 16, vidx);
            emit(&a, enc_str64_base(19, 16));

            if (net_send_count < 128) {
                net_send_calls[net_send_count++] = (NetSendSite){
                    .adr_ip_idx = adr_ip,
                    .adr_msg_idx = adr_msg,
                    .mov_msg_len_idx = mov_ml,
                    .adr_lr_idx = adr_lr,
                    .b_idx = b_idx,
                    .ip_sidx = ip_sidx,
                    .msg_sidx = msg_sidx,
                    .target_label = lbl_net_send
                };
            }
        } else if (strcmp(p, "berhenti") == 0) {
            int target_loop = -1;
            for (int k = blk_sp - 1; k >= 0; k--) {
                if (blk_stack[k].kind == BLK_LOOP) {
                    target_loop = blk_stack[k].end_label;
                    break;
                }
            }
            if (target_loop >= 0) {
                add_fixup(&a, target_loop, -1);
            } else {
                emit(&a, enc_movz64(0, 0));
                emit(&a, enc_movz64(8, 93));
                emit(&a, enc_svc0());
            }
        } else if (strcmp(p, "lewati") == 0) {
            for (int k = blk_sp - 1; k >= 0; k--) {
                if (blk_stack[k].kind == BLK_LOOP) {
                    add_fixup(&a, blk_stack[k].start_label, -1);
                    break;
                }
            }
        } else if (sscanf(p, "tunggu %63s", ea) == 1) {
            emit_operand_to_reg(&a, ea, 19, vars, &var_count);
            size_t adr_idx = a.count;
            emit(&a, 0xd503201fU);
            size_t b_idx = a.count;
            emit(&a, 0xd503201fU);
            if (print_num_count < 512) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_idx,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_sleep_sec
                };
            }
        } else if (sscanf(p, "tulis_file \"%255[^\"]\", \"%511[^\"]\"", fpath_buf, fdata_buf) == 2) {
            int psidx = add_str_lit_ex(strs, &str_count, fpath_buf, 0, 1);
            int dsidx = add_str_lit_ex(strs, &str_count, fdata_buf, 1, 0);
            size_t adr_p = a.count; emit(&a, 0xd503201fU);
            size_t adr_d = a.count; emit(&a, 0xd503201fU);
            size_t mov_l = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            if (file_write_count < 256) {
                file_write_calls[file_write_count++] = (FileWriteSite){
                    .adr_path_idx = adr_p,
                    .adr_data_idx = adr_d,
                    .mov_len_idx = mov_l,
                    .path_sidx = psidx,
                    .data_sidx = dsidx
                };
            }
            if (print_num_count < 512) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_lr,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_file_write
                };
            }
        } else if (sscanf(p, "baca_file \"%255[^\"]\", $%63s", fpath_buf, vname) == 2) {
            int psidx = add_str_lit_ex(strs, &str_count, fpath_buf, 0, 1);
            int vidx = find_or_add_var(vars, &var_count, vname);
            size_t cap = 256;
            size_t pool_off = read_pool_cursor;
            read_pool_cursor += (cap + 15U) & ~15ULL;

            size_t adr_p = a.count; emit(&a, 0xd503201fU);
            size_t adr_b = a.count; emit(&a, 0xd503201fU);
            size_t mov_c = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            emit(&a, enc_mov_rr64(19, 0));
            emit_var_addr(&a, 16, vidx);
            emit(&a, enc_str64_base(19, 16));

            if (file_read_count < 256) {
                file_read_calls[file_read_count++] = (FileReadSite){
                    .adr_path_idx = adr_p,
                    .adr_buf_idx = adr_b,
                    .mov_cap_idx = mov_c,
                    .adr_lr_idx = adr_lr,
                    .b_idx = b_idx,
                    .path_sidx = psidx,
                    .read_buf_offset = (int)pool_off,
                    .read_cap = cap,
                    .target_label = lbl_file_read
                };
            }
        } else if (strncmp(p, "daftar $", 8) == 0) {
            if (sscanf(p, "daftar $%63[^= ] = [%511[^]]]", aname, items_buf) == 2 && arr_count < MAX_ARRS) {
                int aidx = (int)arr_count++;
                ArrSlot *ar = &arrs[aidx];
                memset(ar, 0, sizeof(*ar));
                snprintf(ar->name, sizeof(ar->name), "%s", aname);

                char copy[512];
                snprintf(copy, sizeof(copy), "%s", items_buf);
                char *saveptr = NULL;
                char *tok = strtok_r(copy, ",", &saveptr);
                while (tok && ar->len < MAX_ARR_LEN) {
                    char *clean = ltrim(tok);
                    ar->init_vals[ar->len++] = (int64_t)strtoll(clean, NULL, 10);
                    tok = strtok_r(NULL, ",", &saveptr);
                }
            }
        } else if (sscanf(p, "ambil $%63[^= ] = $%63[^[][%63[^]]]", vname, aname, idx_tok) == 3) {
            int aidx = find_arr(arrs, arr_count, aname);
            if (aidx < 0) aidx = 0;
            int vidx = find_or_add_var(vars, &var_count, vname);
            emit_operand_to_reg(&a, idx_tok, 9, vars, &var_count);
            emit(&a, enc_lsl64_imm(9, 9, 3));
            size_t adr_i = a.count; emit(&a, 0xd503201fU);
            size_t mov_i = a.count; emit(&a, 0xd503201fU);
            emit(&a, enc_add_rrr64(16, 22, 9));
            emit(&a, enc_ldr64_base(9, 16));
            emit_var_addr(&a, 16, vidx);
            emit(&a, enc_str64_base(9, 16));
            if (arr_ref_count < 1024 && arr_count > 0) {
                arr_refs[arr_ref_count++] = (DataRefSite){
                    .adr_insn_idx = adr_i,
                    .mov_len_idx = mov_i,
                    .item_idx = aidx
                };
            }
        } else if (sscanf(p, "ubah $%63[^[][%63[^]]] = %63s", aname, idx_tok, val_tok) == 3) {
            int aidx = find_arr(arrs, arr_count, aname);
            if (aidx < 0) aidx = 0;
            emit_operand_to_reg(&a, idx_tok, 9, vars, &var_count);
            emit(&a, enc_lsl64_imm(9, 9, 3));
            emit_operand_to_reg(&a, val_tok, 10, vars, &var_count);
            size_t adr_i = a.count; emit(&a, 0xd503201fU);
            size_t mov_i = a.count; emit(&a, 0xd503201fU);
            emit(&a, enc_add_rrr64(16, 22, 9));
            emit(&a, enc_str64_base(10, 16));
            if (arr_ref_count < 1024 && arr_count > 0) {
                arr_refs[arr_ref_count++] = (DataRefSite){
                    .adr_insn_idx = adr_i,
                    .mov_len_idx = mov_i,
                    .item_idx = aidx
                };
            }
        } else if (sscanf(p, "fungsi %63[^(](%255[^)]):", fname, args_buf) == 2) {
            if (func_count < MAX_FUNCS) {
                int fidx = (int)func_count++;
                FuncDef *fd = &funcs[fidx];
                memset(fd, 0, sizeof(*fd));
                snprintf(fd->name, sizeof(fd->name), "%s", fname);
                fd->start_label = new_label(&a);
                fd->end_label = new_label(&a);

                add_fixup(&a, fd->end_label, -1);
                bind_label(&a, fd->start_label);
                emit(&a, enc_stp_fp_lr_pre());

                char pcopy[256];
                snprintf(pcopy, sizeof(pcopy), "%s", args_buf);
                char *psave = NULL;
                char *ptok = strtok_r(pcopy, ",", &psave);
                while (ptok && fd->param_count < MAX_PARAMS) {
                    char *clean = ltrim(ptok);
                    if (clean[0] == '$') clean++;
                    char pname[64] = {0};
                    size_t k = 0;
                    while (clean[k] && (isalnum((unsigned char)clean[k]) || clean[k] == '_') && k < 63) {
                        pname[k] = clean[k];
                        k++;
                    }
                    pname[k] = '\0';
                    if (pname[0] != '\0') {
                        int pidx = fd->param_count++;
                        snprintf(fd->params[pidx], sizeof(fd->params[pidx]), "%s", pname);
                        int vidx = find_or_add_var(vars, &var_count, pname);
                        emit_var_addr(&a, 16, vidx);
                        emit(&a, enc_str64_base((uint32_t)pidx, 16));
                    }
                    ptok = strtok_r(NULL, ",", &psave);
                }

                blk_stack[blk_sp++] = (BlockFrame){
                    .kind = BLK_FUNC,
                    .block_indent = indent,
                    .start_label = fd->start_label,
                    .end_label = fd->end_label,
                    .else_label = -1,
                    .has_else = 0,
                    .func_idx = fidx
                };
            }
        } else if (strncmp(p, "kembalikan ", 11) == 0 || strncmp(p, "hasilkan ", 9) == 0) {
            const char *expr = ltrim(strncmp(p, "kembalikan ", 11) == 0 ? p + 11 : p + 9);
            if (sscanf(expr, "%63s %7s %63s", ea, op_str, eb) == 3) {
                emit_operand_to_reg(&a, ea, 9, vars, &var_count);
                emit_operand_to_reg(&a, eb, 10, vars, &var_count);
                emit_binop_reg(&a, op_str, 0, 9, 10);
            } else {
                emit_operand_to_reg(&a, expr, 0, vars, &var_count);
            }
            emit(&a, enc_ldp_fp_lr_post());
            emit(&a, 0xd65f03c0U);
        } else if (sscanf(p, "simpan $%63[^= ] = %63[^(](%255[^)])", vname, fname, args_buf) == 3) {
            FuncDef *fn = find_func(funcs, func_count, fname);
            int idx = find_or_add_var(vars, &var_count, vname);
            if (fn) {
                emit_call_to_reg0(&a, fn, args_buf, vars, &var_count, fn_calls, &fn_call_count);
            } else {
                emit_load_i64(&a, 0, 0);
            }
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(0, 16));
        } else if (sscanf(p, "simpan $%63[^= ] = %63s %7s %63s", vname, ea, op_str, eb) == 4) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_operand_to_reg(&a, ea, 9, vars, &var_count);
            emit_operand_to_reg(&a, eb, 10, vars, &var_count);
            emit_binop_reg(&a, op_str, 9, 9, 10);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (strncmp(p, "baca_rtson_str ", 15) == 0) {
            char rpath[256] = {0}, rkey[64] = {0}, rvar[64] = {0}, rval[512] = {0};
            const char *arrow = strstr(p + 15, "->");
            const char *ke = arrow ? strstr(arrow + 2, " ke $") : NULL;
            const char *q1 = strchr(p + 15, '"');
            const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && arrow && ke && q2 < arrow && arrow < ke) {
                size_t plen = (size_t)(q2 - q1 - 1);
                if (plen < sizeof(rpath)) {
                    memcpy(rpath, q1 + 1, plen);
                    rpath[plen] = '\0';
                    const char *ks = arrow + 2;
                    while (*ks == ' ' || *ks == '\t') ks++;
                    size_t klen = 0;
                    while (ks[klen] && ks + klen < ke && ks[klen] != ' ' && ks[klen] != '\t' && klen + 1 < sizeof(rkey)) {
                        rkey[klen] = ks[klen];
                        klen++;
                    }
                    rkey[klen] = '\0';
                    const char *vs = ke + 5;
                    size_t vlen = 0;
                    while (vs[vlen] && vs[vlen] != ' ' && vs[vlen] != '\t' && vs[vlen] != '\r' && vs[vlen] != '\n' && vlen + 1 < sizeof(rvar)) {
                        rvar[vlen] = vs[vlen];
                        vlen++;
                    }
                    rvar[vlen] = '\0';
                    if (rkey[0] && rvar[0]) {
                        if (!rtson_lookup_str(rpath, rkey, rval, sizeof(rval))) {
                            fprintf(stderr, "[RinaturalScript][RTSON] Key string '%s' tidak ditemukan di %s\n", rkey, rpath);
                        } else {
                        int sidx = rtson_find_str_var(rvar);
                        if (sidx < 0 && rtson_str_var_count < 64) {
                            sidx = rtson_str_var_count++;
                            snprintf(rtson_str_vars[sidx].name, sizeof(rtson_str_vars[sidx].name), "%s", rvar);
                        }
                        if (sidx >= 0) {
                            snprintf(rtson_str_vars[sidx].val, sizeof(rtson_str_vars[sidx].val), "%s", rval);
                        }
                        }
                    }
                }
            }
} else if (strncmp(p, "muat_rtson ", 11) == 0) {
            char rpath[256] = {0};
            const char *arrow = strstr(p + 11, "->");
            if (arrow) {
                const char *q1 = strchr(p + 11, '"');
                const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
                if (q1 && q2 && q2 < arrow && (size_t)(q2 - q1 - 1) < sizeof(rpath)) {
                    memcpy(rpath, q1 + 1, (size_t)(q2 - q1 - 1));
                    rpath[q2 - q1 - 1] = '\0';
                    const char *cur = arrow + 2;
                    while (*cur) {
                        const char *dl = strchr(cur, '$');
                        if (!dl) break;
                        char vkey[64] = {0};
                        dl++;
                        while (dl[i] && dl[i] != ',' && dl[i] != ' ' && dl[i] != '\t' && i + 1 < sizeof(vkey)) {
                            vkey[i] = dl[i];
                            i++;
                        }
                        vkey[i] = '\0';
                        long long rval = 0;
                        if (vkey[0]) {
                        if (!rtson_lookup_int(rpath, vkey, &rval)) {
                            fprintf(stderr, "[RinaturalScript][RTSON] Key angka '%s' tidak ditemukan di %s\n", vkey, rpath);
                        } else {
                            int idx = find_or_add_var(vars, &var_count, vkey);
                            vars[idx].init_val = 0;
                            emit_load_i64(&a, 9, (int64_t)rval);
                            emit_var_addr(&a, 16, idx);
                            emit(&a, enc_str64_base(9, 16));
                        }
                        }
                        cur = dl + i;
                    }
                }
            }
} else if (sscanf(p, "simpan $%63[^= ] = %lld", vname, &num) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            vars[idx].init_val = 0;
            emit_load_i64(&a, 9, (int64_t)num);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "simpan $%63[^= ] = %63s", vname, ea) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_operand_to_reg(&a, ea, 9, vars, &var_count);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "tambah $%63[^= ] = %63s", vname, rhs) == 2 ||
                   sscanf(p, "$%63s += %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_add_rrr64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "kurangi $%63[^= ] = %63s", vname, rhs) == 2 ||
                   sscanf(p, "$%63s -= %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_sub_rrr64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "$%63s *= %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_mul_rrr64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "$%63s /= %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_sdiv64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "tambah %63s ke $%63s", rhs, vname) == 2 ||
                   sscanf(p, "$%63s ditambah %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_add_rrr64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "kurangi %63s dari $%63s", rhs, vname) == 2 ||
                   sscanf(p, "$%63s dikurangi %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_sub_rrr64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "%63s + %63s = %63s", rhs, vname, ea) == 3) {
            /* Ekspresi/penegasan natural seperti: 5 + 5 = 10 */
            emit_operand_to_reg(&a, rhs, 9, vars, &var_count);
            emit_operand_to_reg(&a, vname, 10, vars, &var_count);
            emit(&a, enc_add_rrr64(9, 9, 10));
            emit_operand_to_reg(&a, ea, 11, vars, &var_count);
        } else if (sscanf(p, "%63s - %63s = %63s", rhs, vname, ea) == 3) {
            /* Ekspresi/penegasan natural pengurangan seperti: 10 - 3 = 7 */
            emit_operand_to_reg(&a, rhs, 9, vars, &var_count);
            emit_operand_to_reg(&a, vname, 10, vars, &var_count);
            emit(&a, enc_sub_rrr64(9, 9, 10));
            emit_operand_to_reg(&a, ea, 11, vars, &var_count);
        } else if (sscanf(p, "jika %63s %7s %63[^:]:", lhs, op, rhs) == 3) {
            emit_operand_to_reg(&a, lhs, 9, vars, &var_count);
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_cmp_rr64(9, 10));
            int inv = invert_cond(op);
            if (inv < 0) inv = 1;
            int lbl_else = new_label(&a);
            int lbl_end = new_label(&a);
            add_fixup(&a, lbl_else, inv);
            blk_stack[blk_sp++] = (BlockFrame){
                .kind = BLK_IF,
                .block_indent = indent,
                .start_label = -1,
                .end_label = lbl_end,
                .else_label = lbl_else,
                .has_else = 0,
                .func_idx = -1
            };
        } else if (sscanf(p, "ulang %63s %7s %63[^:]:", lhs, op, rhs) == 3) {
            int lbl_start = new_label(&a);
            int lbl_end = new_label(&a);
            bind_label(&a, lbl_start);
            emit_operand_to_reg(&a, lhs, 9, vars, &var_count);
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_cmp_rr64(9, 10));
            int inv = invert_cond(op);
            if (inv < 0) inv = 1;
            add_fixup(&a, lbl_end, inv);
            blk_stack[blk_sp++] = (BlockFrame){
                .kind = BLK_LOOP,
                .block_indent = indent,
                .start_label = lbl_start,
                .end_label = lbl_end,
                .else_label = -1,
                .has_else = 0,
                .func_idx = -1
            };
        } else if (strcmp(p, "coba:") == 0) {
            int lbl_catch = new_label(&a);
            int lbl_end = new_label(&a);
            blk_stack[blk_sp++] = (BlockFrame){
                .kind = BLK_TRY,
                .block_indent = indent,
                .start_label = -1,
                .end_label = lbl_end,
                .else_label = lbl_catch,
                .has_else = 0,
                .func_idx = -1
            };
        } else if (sscanf(p, "tampilkan \"%511[^\"]\"", str_buf) == 1) {
            int sidx = add_str_lit_ex(strs, &str_count, str_buf, 1, 0);
            size_t adr_s_idx = a.count; emit(&a, 0xd503201fU);
            size_t mov_l_idx = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr_idx = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            if (print_str_count < 512) {
                print_str_calls[print_str_count++] = (DataRefSite){
                    .adr_insn_idx = adr_s_idx,
                    .mov_len_idx = mov_l_idx,
                    .item_idx = sidx
                };
            }
            if (print_num_count < 512) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_lr_idx,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_print_str
                };
            }
        } else if (strncmp(p, "tampilkan $", 11) == 0) {
            char dname[64] = {0};
            if (sscanf(p, "tampilkan $%63s", dname) == 1) {
                int sidx_var = rtson_find_str_var(dname);
                if (sidx_var >= 0) {
                    int sidx = add_str_lit_ex(strs, &str_count, rtson_str_vars[sidx_var].val, 1, 0);
                    size_t adr_s_idx = a.count; emit(&a, 0xd503201fU);
                    size_t mov_l_idx = a.count; emit(&a, 0xd503201fU);
                    size_t adr_lr_idx = a.count; emit(&a, 0xd503201fU);
                    size_t b_idx = a.count; emit(&a, 0xd503201fU);
                    if (print_str_count < 512) {
                        print_str_calls[print_str_count++] = (DataRefSite){
                            .adr_insn_idx = adr_s_idx,
                            .mov_len_idx = mov_l_idx,
                            .item_idx = sidx
                        };
                    }
                    if (print_num_count < 512) {
                        print_num_calls[print_num_count++] = (CallSite){
                            .adr_insn_idx = adr_lr_idx,
                            .b_insn_idx = b_idx,
                            .target_label = lbl_print_str
                        };
                    }
                } else {
                    int idx = find_or_add_var(vars, &var_count, dname);
                    emit_var_addr(&a, 16, idx);
                    emit(&a, enc_ldr64_base(19, 16));
                    size_t adr_idx = a.count; emit(&a, 0xd503201fU);
                    size_t b_idx = a.count; emit(&a, 0xd503201fU);
                    if (print_num_count < 512) {
                        print_num_calls[print_num_count++] = (CallSite){
                            .adr_insn_idx = adr_idx,
                            .b_insn_idx = b_idx,
                            .target_label = lbl_print_num
                        };
                    }
                }
            }
        } else if (0) {
            char dname[64] = {0};
            if (sscanf(p, "tampilkan $%63s", dname) == 1) {
                int idx = find_or_add_var(vars, &var_count, dname);
                emit_var_addr(&a, 16, idx);
                emit(&a, enc_ldr64_base(19, 16));
                size_t adr_idx = a.count; emit(&a, 0xd503201fU);
                size_t b_idx = a.count; emit(&a, 0xd503201fU);
                if (print_num_count < 512) {
                    print_num_calls[print_num_count++] = (CallSite){
                        .adr_insn_idx = adr_idx,
                        .b_insn_idx = b_idx,
                        .target_label = lbl_print_num
                    };
                }
            }
        } else if (sscanf(p, "%63[^(](%255[^)])", fname, args_buf) == 2 && find_func(funcs, func_count, fname)) {
            FuncDef *fn = find_func(funcs, func_count, fname);
            emit_call_to_reg0(&a, fn, args_buf, vars, &var_count, fn_calls, &fn_call_count);
        } else if (strcmp(p, "body:") == 0) {
            // Awal blok deklarasi UI mandiri RinaturalScript (dicetak sebagai struktur deklaratif)
            int sidx = add_str_lit_ex(strs, &str_count, "[UI body]", 1, 0);
            size_t adr_s_idx = a.count; emit(&a, 0xd503201fU);
            size_t mov_l_idx = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr_idx = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            if (print_str_count < 512) {
                print_str_calls[print_str_count++] = (DataRefSite){
                    .adr_insn_idx = adr_s_idx,
                    .mov_len_idx = mov_l_idx,
                    .item_idx = sidx
                };
            }
            if (print_num_count < 512) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_lr_idx,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_print_str
                };
            }
        } else if (indent > 0 && strchr(p, ':') != NULL &&
                   strncmp(p, "jika ", 5) != 0 &&
                   strncmp(p, "atau_jika ", 10) != 0 &&
                   strncmp(p, "lainnya:", 8) != 0 &&
                   strncmp(p, "ulang ", 6) != 0 &&
                   strncmp(p, "fungsi ", 7) != 0 &&
                   strncmp(p, "coba:", 5) != 0) {
            // Baris properti atau sub-blok UI di dalam body: (format kunci: nilai)
            char ui_line[560];
            snprintf(ui_line, sizeof(ui_line), "  %s", p);
            int sidx = add_str_lit_ex(strs, &str_count, ui_line, 1, 0);
            size_t adr_s_idx = a.count; emit(&a, 0xd503201fU);
            size_t mov_l_idx = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr_idx = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            if (print_str_count < 512) {
                print_str_calls[print_str_count++] = (DataRefSite){
                    .adr_insn_idx = adr_s_idx,
                    .mov_len_idx = mov_l_idx,
                    .item_idx = sidx
                };
            }
            if (print_num_count < 512) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_lr_idx,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_print_str
                };
            }
        } else if (strncmp(p, "baca ", 5) == 0 || strncmp(p, "terima ", 7) == 0 || strncmp(p, "balas ", 6) == 0) {
            // Eskalasi Bot: tampilkan aksi bot sementara (siap disambungkan ke socket/webhook)
            char bot_line[560];
            snprintf(bot_line, sizeof(bot_line), "[BOT] %s", p);
            int sidx = add_str_lit_ex(strs, &str_count, bot_line, 1, 0);
            size_t adr_s_idx = a.count; emit(&a, 0xd503201fU);
            size_t mov_l_idx = a.count; emit(&a, 0xd503201fU);
            size_t adr_lr_idx = a.count; emit(&a, 0xd503201fU);
            size_t b_idx = a.count; emit(&a, 0xd503201fU);
            if (print_str_count < 512) {
                print_str_calls[print_str_count++] = (DataRefSite){
                    .adr_insn_idx = adr_s_idx,
                    .mov_len_idx = mov_l_idx,
                    .item_idx = sidx
                };
            }
            if (print_num_count < 512) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_lr_idx,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_print_str
                };
            }
        } else if (is_known_extension_stmt(p)) {
            emit(&a, 0xd503201fU);
        } else {
            fprintf(stderr, "[RinaturalScript] Baris tidak dikenali di baris %zu: %s\n", i + 1, p);
            asm_free(&a);
            return 1;
        }
    }

    close_blocks(&a, blk_stack, &blk_sp, -1, funcs);

    emit(&a, enc_movz64(0, 0));
    emit(&a, enc_movz64(8, 93));
    emit(&a, enc_svc0());

    int rc = build_and_write_elf64(
        out_path, &a,
        vars, var_count,
        arrs, arr_count,
        strs, str_count,
        print_num_calls, print_num_count,
        print_str_calls, print_str_count,
        file_write_calls, file_write_count,
        file_read_calls, file_read_count,
        net_get_calls, net_get_count,
        net_send_calls, net_send_count,
        read_pool_cursor,
        arr_refs, arr_ref_count,
        fn_calls, fn_call_count
    );

    asm_free(&a);
    return rc;
}
