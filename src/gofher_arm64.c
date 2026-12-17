#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PAGE_SIZE   0x1000ULL
#define BASE_ADDR   0x400000ULL
#define CODE_OFFSET 0x80ULL
#define MAX_VARS    64
#define MAX_FUNCS   32
#define MAX_PARAMS  4
#define MAX_STRS    128
#define MAX_ARRS    32
#define MAX_ARR_LEN 32
#define MAX_INSNS   8192

typedef struct {
    char name[64];
    int64_t init_val;
} VarSlot;

typedef struct {
    char name[64];
    int len;
    int64_t init_vals[MAX_ARR_LEN];
    size_t offset_in_data;
} ArrSlot;

typedef struct {
    char name[64];
    int start_label;
    int end_label;
    int param_count;
    char params[MAX_PARAMS][64];
} FuncDef;

typedef struct {
    char *data;
    size_t len;
    size_t offset_in_data;
} StrLit;

typedef struct {
    size_t insn_idx;
    int target_label;
    int cond; // -2 = ADR X20 to vars, -1 = unconditional B, >=0 = B.cond
} Fixup;

typedef struct {
    size_t adr_insn_idx;
    size_t b_insn_idx;
    int target_label;
} CallSite;

typedef struct {
    size_t adr_insn_idx;
    size_t mov_len_idx;
    int item_idx;
} DataRefSite;

typedef struct {
    size_t adr_path_idx;
    size_t adr_data_idx;
    size_t mov_len_idx;
    int path_sidx;
    int data_sidx;
} FileWriteSite;

typedef struct {
    uint32_t *insns;
    size_t count;
    size_t cap;
    size_t label_pc[2048];
    int next_label;
    Fixup fixups[4096];
    size_t fixup_count;
} Asm;

static void asm_init(Asm *a) {
    a->cap = MAX_INSNS;
    a->insns = (uint32_t *)calloc(a->cap, sizeof(uint32_t));
    a->count = 0;
    a->next_label = 0;
    a->fixup_count = 0;
}

static void asm_free(Asm *a) {
    free(a->insns);
}

static void emit(Asm *a, uint32_t insn) {
    if (a->count >= a->cap) {
        a->cap *= 2;
        a->insns = (uint32_t *)realloc(a->insns, a->cap * sizeof(uint32_t));
    }
    a->insns[a->count++] = insn;
}

static int new_label(Asm *a) {
    if (a->next_label >= 2048) {
        fprintf(stderr, "[RinaturalScript] Terlalu banyak label.\n");
        exit(1);
    }
    return a->next_label++;
}

static void bind_label(Asm *a, int lbl) {
    a->label_pc[lbl] = a->count;
}

static void add_fixup(Asm *a, int lbl, int cond) {
    if (a->fixup_count >= 4096) {
        fprintf(stderr, "[RinaturalScript] Terlalu banyak fixup.\n");
        exit(1);
    }
    a->fixups[a->fixup_count++] = (Fixup){
        .insn_idx = a->count,
        .target_label = lbl,
        .cond = cond
    };
    emit(a, 0xd503201fU);
}

/* Encodings AArch64 (32-bit little-endian) */
static uint32_t enc_movz64(uint32_t rd, uint16_t imm16) {
    return 0xd2800000U | ((uint32_t)imm16 << 5) | (rd & 0x1fU);
}

static uint32_t enc_mov_rr64(uint32_t rd, uint32_t rn) {
    return 0xaa0003e0U | ((rn & 0x1fU) << 16) | (rd & 0x1fU);
}

static uint32_t enc_add64_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
    return 0x91000000U | (((uint32_t)imm12 & 0xfffU) << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_sub64_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
    return 0xd1000000U | (((uint32_t)imm12 & 0xfffU) << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_add_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x8b000000U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_add_sp_r64(uint32_t rd, uint32_t rm) {
    return 0x8b2063e0U | ((rm & 0x1fU) << 16) | (rd & 0x1fU);
}

static uint32_t enc_sub_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xcb000000U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_neg64(uint32_t rd, uint32_t rm) {
    return 0xcb0003e0U | ((rm & 0x1fU) << 16) | (rd & 0x1fU); // SUB Xd, XZR, Xm
}

static uint32_t enc_mul_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9b007c00U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_lsl64_imm(uint32_t rd, uint32_t rn, uint32_t shift) {
    uint32_t immr = (64U - (shift & 63U)) & 63U;
    uint32_t imms = 63U - (shift & 63U);
    return 0xd3400000U | (immr << 16) | (imms << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_sdiv64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9ac00c00U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_udiv64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9ac00800U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_msub64(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return 0x9b008000U | ((rm & 0x1fU) << 16) | ((ra & 0x1fU) << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

static uint32_t enc_cmp_rr64(uint32_t rn, uint32_t rm) {
    return 0xeb00001fU | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5);
}

static uint32_t enc_b_rel(int32_t insn_delta) {
    uint32_t imm26 = (uint32_t)insn_delta & 0x03ffffffU;
    return 0x14000000U | imm26;
}

static uint32_t enc_bcond_rel(int32_t insn_delta, uint32_t cond) {
    uint32_t imm19 = (uint32_t)insn_delta & 0x0007ffffU;
    return 0x54000000U | (imm19 << 5) | (cond & 0xfU);
}

static uint32_t enc_ldr64_base(uint32_t rt, uint32_t rn) {
    return 0xf9400000U | ((rn & 0x1fU) << 5) | (rt & 0x1fU);
}

static uint32_t enc_str64_base(uint32_t rt, uint32_t rn) {
    return 0xf9000000U | ((rn & 0x1fU) << 5) | (rt & 0x1fU);
}

static uint32_t enc_stp_fp_lr_pre(void) {
    return 0xa9bf7bfdU;
}

static uint32_t enc_ldp_fp_lr_post(void) {
    return 0xa8c17bfdU;
}

static uint32_t enc_adr64(uint32_t rd, int32_t byte_offset) {
    uint32_t imm = (uint32_t)byte_offset;
    uint32_t immlo = imm & 0x3U;
    uint32_t immhi = (imm >> 2) & 0x7ffffU;
    return 0x10000000U | (immlo << 29) | (immhi << 5) | (rd & 0x1fU);
}

static uint32_t enc_svc0(void) {
    return 0xd4000001U;
}

static void emit_load_u64(Asm *a, uint32_t rd, uint64_t u) {
    emit(a, enc_movz64(rd, (uint16_t)(u & 0xffffU)));
    if ((u >> 16) & 0xffffU) {
        emit(a, 0xf2a00000U | (((uint32_t)((u >> 16) & 0xffffU)) << 5) | (rd & 0x1fU));
    }
    if ((u >> 32) & 0xffffU) {
        emit(a, 0xf2c00000U | (((uint32_t)((u >> 32) & 0xffffU)) << 5) | (rd & 0x1fU));
    }
    if ((u >> 48) & 0xffffU) {
        emit(a, 0xf2e00000U | (((uint32_t)((u >> 48) & 0xffffU)) << 5) | (rd & 0x1fU));
    }
}

static void emit_load_i64(Asm *a, uint32_t rd, int64_t val) {
    if (val >= 0) {
        emit_load_u64(a, rd, (uint64_t)val);
    } else {
        uint64_t pos = (val == INT64_MIN) ? (1ULL << 63) : (uint64_t)(-val);
        emit_load_u64(a, rd, pos);
        emit(a, enc_neg64(rd, rd));
    }
}

static void emit_binop_reg(Asm *a, char op_ch, uint32_t rd, uint32_t rn, uint32_t rm) {
    if (op_ch == '+') {
        emit(a, enc_add_rrr64(rd, rn, rm));
    } else if (op_ch == '-') {
        emit(a, enc_sub_rrr64(rd, rn, rm));
    } else if (op_ch == '*') {
        emit(a, enc_mul_rrr64(rd, rn, rm));
    } else if (op_ch == '/') {
        emit(a, enc_sdiv64(rd, rn, rm));
    } else if (op_ch == '%') {
        emit(a, enc_sdiv64(17, rn, rm));
        emit(a, enc_msub64(rd, 17, rm, rn));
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
    char *buf = (char *)malloc(raw_len + 4);
    size_t out_i = 0;
    for (size_t i = 0; i < raw_len; i++) {
        if (raw_text[i] == '\\' && i + 1 < raw_len) {
            if (raw_text[i + 1] == 'n') {
                buf[out_i++] = '\n';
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

static int has_rts_ext(const char *p) {
    size_t n = strlen(p);
    return n >= 3 && strcmp(p + n - 3, ".rts") == 0;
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

static void emit_operand_to_reg(Asm *a, const char *tok, uint32_t rd, VarSlot *vars, size_t *var_count) {
    while (*tok == ' ' || *tok == '\t') tok++;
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
        return;
    }
    long long num = strtoll(tok, NULL, 10);
    emit_load_i64(a, rd, (int64_t)num);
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
    if (*call_count < 512) {
        calls[(*call_count)++] = (CallSite){
            .adr_insn_idx = adr_idx,
            .b_insn_idx = b_idx,
            .target_label = fn->start_label
        };
    }
}

static int invert_cond(const char *op) {
    if (strcmp(op, "==") == 0) return 1;  // NE
    if (strcmp(op, "!=") == 0) return 0;  // EQ
    if (strcmp(op, "<")  == 0) return 10; // GE
    if (strcmp(op, "<=") == 0) return 12; // GT
    if (strcmp(op, ">")  == 0) return 13; // LE
    if (strcmp(op, ">=") == 0) return 11; // LT
    return -1;
}

typedef enum {
    BLK_IF,
    BLK_LOOP,
    BLK_FUNC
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
        if (f.kind == BLK_IF) {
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

int main(int argc, char **argv) {
    const char *in_path = (argc >= 2) ? argv[1] : "examples/v06_0_09_test.rts";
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

    char lines[512][1024];
    size_t nlines = 0;
    while (nlines < 512 && fgets(lines[nlines], sizeof(lines[nlines]), fp)) {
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
    int lbl_after_helper = new_label(&a);

    add_fixup(&a, lbl_vars_ptr, -2);
    add_fixup(&a, lbl_after_helper, -1);

    /* Rutin cetak angka desimal bertanda (X19, signed 64-bit) + '\n' ke fd=1 (stdout) */
    bind_label(&a, lbl_print_num);
    emit(&a, enc_sub64_imm(31, 31, 32));
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(19, 13));
    int lbl_not_neg = new_label(&a);
    add_fixup(&a, lbl_not_neg, 10); // GE: X19 >= 0

    emit(&a, enc_neg64(19, 19));
    emit(&a, enc_movz64(0, 45)); // '-'
    emit(&a, 0x390003e0U);      // STRB W0, [SP]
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
    emit(&a, enc_add64_imm(1, 31, 0));
    emit(&a, enc_movz64(2, 1));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());
    add_fixup(&a, lbl_pop_loop, -1);

    bind_label(&a, lbl_pop_done);
    emit(&a, enc_movz64(0, 10));
    emit(&a, 0x390003e0U); // STRB W0, [SP]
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

    /* Rutin tulis file via syscall ARM64: X21 = path (null-term), X22 = data ptr, X23 = len */
    bind_label(&a, lbl_file_write);
    emit(&a, enc_stp_fp_lr_pre());
    emit(&a, enc_sub64_imm(31, 31, 16));
    emit(&a, enc_str64_base(22, 31));      // simpan data ptr di [SP]
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_str64_base(23, 16));      // simpan len di [SP+8]

    // openat(AT_FDCWD=-100, path=X21, flags=0x241, mode=0644=0x1a4) -> syscall 56
    emit_load_i64(&a, 0, -100);
    emit(&a, enc_mov_rr64(1, 21));
    emit(&a, enc_movz64(2, 0x241));
    emit(&a, enc_movz64(3, 0x1a4));
    emit(&a, enc_movz64(8, 56));
    emit(&a, enc_svc0());

    // Jika X0 < 0 (LT = 11), lewati write & close
    emit(&a, enc_movz64(13, 0));
    emit(&a, enc_cmp_rr64(0, 13));
    int lbl_fw_fail = new_label(&a);
    add_fixup(&a, lbl_fw_fail, 11);

    // write(fd=X0, buf=[SP], count=[SP+8]) -> syscall 64
    emit(&a, enc_mov_rr64(9, 0));         // simpan fd di X9
    emit(&a, enc_ldr64_base(1, 31));
    emit(&a, enc_add64_imm(16, 31, 8));
    emit(&a, enc_ldr64_base(2, 16));
    emit(&a, enc_mov_rr64(0, 9));
    emit(&a, enc_movz64(8, 64));
    emit(&a, enc_svc0());

    // close(fd=X9) -> syscall 57
    emit(&a, enc_mov_rr64(0, 9));
    emit(&a, enc_movz64(8, 57));
    emit(&a, enc_svc0());

    bind_label(&a, lbl_fw_fail);

    emit(&a, enc_add64_imm(31, 31, 16));
    emit(&a, enc_ldp_fp_lr_post());
    emit(&a, 0xd65f03c0U);

    bind_label(&a, lbl_after_helper);

    BlockFrame blk_stack[32];
    int blk_sp = 0;

    CallSite print_num_calls[256];
    size_t print_num_count = 0;

    DataRefSite print_str_calls[256];
    size_t print_str_count = 0;

    FileWriteSite file_write_calls[128];
    size_t file_write_count = 0;

    DataRefSite arr_refs[512];
    size_t arr_ref_count = 0;

    CallSite fn_calls[512];
    size_t fn_call_count = 0;

    for (size_t i = 0; i < nlines; i++) {
        char *raw = lines[i];
        int indent = 0;
        while (raw[indent] == ' ') indent++;
        char *p = ltrim(raw);
        if (*p == '\0' || *p == '#') continue;

        int is_else = (strncmp(p, "lainnya:", 8) == 0);
        if (is_else && blk_sp > 0 && blk_stack[blk_sp - 1].kind == BLK_IF && indent == blk_stack[blk_sp - 1].block_indent) {
            BlockFrame *f = &blk_stack[blk_sp - 1];
            add_fixup(&a, f->end_label, -1);
            bind_label(&a, f->else_label);
            f->has_else = 1;
            continue;
        }

        close_blocks(&a, blk_stack, &blk_sp, indent, funcs);

        char vname[64], aname[64], fname[64], args_buf[256], str_buf[512], items_buf[512], idx_tok[64], val_tok[64];
        char fpath_buf[256], fdata_buf[512];
        long long num = 0;
        char lhs[64], op[8], rhs[64];
        char ea[64], eb[64], op_ch = 0;

        if (sscanf(p, "tulis_file \"%255[^\"]\", \"%511[^\"]\"", fpath_buf, fdata_buf) == 2) {
            int psidx = add_str_lit_ex(strs, &str_count, fpath_buf, 0, 1);
            int dsidx = add_str_lit_ex(strs, &str_count, fdata_buf, 1, 0);
            size_t adr_p = a.count;
            emit(&a, 0xd503201fU);
            size_t adr_d = a.count;
            emit(&a, 0xd503201fU);
            size_t mov_l = a.count;
            emit(&a, 0xd503201fU);
            size_t adr_lr = a.count;
            emit(&a, 0xd503201fU);
            size_t b_idx = a.count;
            emit(&a, 0xd503201fU);
            if (file_write_count < 128) {
                file_write_calls[file_write_count++] = (FileWriteSite){
                    .adr_path_idx = adr_p,
                    .adr_data_idx = adr_d,
                    .mov_len_idx = mov_l,
                    .path_sidx = psidx,
                    .data_sidx = dsidx
                };
            }
            if (print_num_count < 256) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_lr,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_file_write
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
            if (aidx < 0) {
                fprintf(stderr, "[RinaturalScript] Daftar '$%s' tidak ditemukan di baris %zu.\n", aname, i + 1);
                asm_free(&a);
                return 1;
            }
            int vidx = find_or_add_var(vars, &var_count, vname);
            emit_operand_to_reg(&a, idx_tok, 9, vars, &var_count);
            emit(&a, enc_lsl64_imm(9, 9, 3));
            size_t adr_i = a.count;
            emit(&a, 0xd503201fU);
            size_t mov_i = a.count;
            emit(&a, 0xd503201fU);
            emit(&a, enc_add_rrr64(16, 22, 9));
            emit(&a, enc_ldr64_base(9, 16));
            emit_var_addr(&a, 16, vidx);
            emit(&a, enc_str64_base(9, 16));
            if (arr_ref_count < 512) {
                arr_refs[arr_ref_count++] = (DataRefSite){
                    .adr_insn_idx = adr_i,
                    .mov_len_idx = mov_i,
                    .item_idx = aidx
                };
            }
        } else if (sscanf(p, "ubah $%63[^[][%63[^]]] = %63s", aname, idx_tok, val_tok) == 3) {
            int aidx = find_arr(arrs, arr_count, aname);
            if (aidx < 0) {
                fprintf(stderr, "[RinaturalScript] Daftar '$%s' tidak ditemukan di baris %zu.\n", aname, i + 1);
                asm_free(&a);
                return 1;
            }
            emit_operand_to_reg(&a, idx_tok, 9, vars, &var_count);
            emit(&a, enc_lsl64_imm(9, 9, 3));
            emit_operand_to_reg(&a, val_tok, 10, vars, &var_count);
            size_t adr_i = a.count;
            emit(&a, 0xd503201fU);
            size_t mov_i = a.count;
            emit(&a, 0xd503201fU);
            emit(&a, enc_add_rrr64(16, 22, 9));
            emit(&a, enc_str64_base(10, 16));
            if (arr_ref_count < 512) {
                arr_refs[arr_ref_count++] = (DataRefSite){
                    .adr_insn_idx = adr_i,
                    .mov_len_idx = mov_i,
                    .item_idx = aidx
                };
            }
        } else if (sscanf(p, "fungsi %63[^(](%255[^)]):", fname, args_buf) == 2) {
            if (func_count >= MAX_FUNCS) {
                fprintf(stderr, "[RinaturalScript] Maksimal fungsi tercapai.\n");
                asm_free(&a);
                return 1;
            }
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
        } else if (strncmp(p, "kembalikan ", 11) == 0) {
            const char *expr = ltrim(p + 11);
            if (sscanf(expr, "%63s %c %63s", ea, &op_ch, eb) == 3 &&
                (op_ch == '+' || op_ch == '-' || op_ch == '*' || op_ch == '/' || op_ch == '%')) {
                emit_operand_to_reg(&a, ea, 9, vars, &var_count);
                emit_operand_to_reg(&a, eb, 10, vars, &var_count);
                emit_binop_reg(&a, op_ch, 0, 9, 10);
            } else {
                emit_operand_to_reg(&a, expr, 0, vars, &var_count);
            }
            emit(&a, enc_ldp_fp_lr_post());
            emit(&a, 0xd65f03c0U);
        } else if (sscanf(p, "simpan $%63[^= ] = %63[^(](%255[^)])", vname, fname, args_buf) == 3) {
            FuncDef *fn = find_func(funcs, func_count, fname);
            if (!fn) {
                fprintf(stderr, "[RinaturalScript] Fungsi '%s' belum didefinisikan di baris %zu.\n", fname, i + 1);
                asm_free(&a);
                return 1;
            }
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_call_to_reg0(&a, fn, args_buf, vars, &var_count, fn_calls, &fn_call_count);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(0, 16));
        } else if (sscanf(p, "simpan $%63[^= ] = %63s %c %63s", vname, ea, &op_ch, eb) == 4 &&
                   (op_ch == '+' || op_ch == '-' || op_ch == '*' || op_ch == '/' || op_ch == '%')) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_operand_to_reg(&a, ea, 9, vars, &var_count);
            emit_operand_to_reg(&a, eb, 10, vars, &var_count);
            emit_binop_reg(&a, op_ch, 9, 9, 10);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "simpan $%63[^= ] = %lld", vname, &num) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            vars[idx].init_val = (int64_t)num;
            emit_load_i64(&a, 9, (int64_t)num);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "tambah $%63[^= ] = %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_add_rrr64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "kurangi $%63[^= ] = %63s", vname, rhs) == 2) {
            int idx = find_or_add_var(vars, &var_count, vname);
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_ldr64_base(9, 16));
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_sub_rrr64(9, 9, 10));
            emit_var_addr(&a, 16, idx);
            emit(&a, enc_str64_base(9, 16));
        } else if (sscanf(p, "jika %63s %7s %63[^:]:", lhs, op, rhs) == 3) {
            emit_operand_to_reg(&a, lhs, 9, vars, &var_count);
            emit_operand_to_reg(&a, rhs, 10, vars, &var_count);
            emit(&a, enc_cmp_rr64(9, 10));
            int inv = invert_cond(op);
            if (inv < 0) {
                fprintf(stderr, "[RinaturalScript] Operator kondisi belum didukung di baris %zu: %s\n", i + 1, op);
                asm_free(&a);
                return 1;
            }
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
            if (inv < 0) {
                fprintf(stderr, "[RinaturalScript] Operator ulang belum didukung di baris %zu: %s\n", i + 1, op);
                asm_free(&a);
                return 1;
            }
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
        } else if (sscanf(p, "tampilkan \"%511[^\"]\"", str_buf) == 1) {
            int sidx = add_str_lit_ex(strs, &str_count, str_buf, 1, 0);
            size_t adr_s_idx = a.count;
            emit(&a, 0xd503201fU);
            size_t mov_l_idx = a.count;
            emit(&a, 0xd503201fU);
            size_t adr_lr_idx = a.count;
            emit(&a, 0xd503201fU);
            size_t b_idx = a.count;
            emit(&a, 0xd503201fU);
            if (print_str_count < 256) {
                print_str_calls[print_str_count++] = (DataRefSite){
                    .adr_insn_idx = adr_s_idx,
                    .mov_len_idx = mov_l_idx,
                    .item_idx = sidx
                };
            }
            if (print_num_count < 256) {
                print_num_calls[print_num_count++] = (CallSite){
                    .adr_insn_idx = adr_lr_idx,
                    .b_insn_idx = b_idx,
                    .target_label = lbl_print_str
                };
            }
        } else if (strncmp(p, "tampilkan $", 11) == 0) {
            char dname[64] = {0};
            if (sscanf(p, "tampilkan $%63s", dname) == 1) {
                int idx = find_or_add_var(vars, &var_count, dname);
                emit_var_addr(&a, 16, idx);
                emit(&a, enc_ldr64_base(19, 16));
                size_t adr_idx = a.count;
                emit(&a, 0xd503201fU);
                size_t b_idx = a.count;
                emit(&a, 0xd503201fU);
                if (print_num_count < 256) {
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
        } else {
            fprintf(stderr, "[RinaturalScript] Baris belum didukung di v0.6.0.09 baris %zu: %s\n", i + 1, p);
            asm_free(&a);
            return 1;
        }
    }

    close_blocks(&a, blk_stack, &blk_sp, -1, funcs);

    emit(&a, enc_movz64(0, 0));
    emit(&a, enc_movz64(8, 93));
    emit(&a, enc_svc0());

    for (size_t c = 0; c < print_num_count; c++) {
        size_t ret_pc = print_num_calls[c].b_insn_idx + 1U;
        int32_t ret_byte_off = (int32_t)(((long)ret_pc - (long)print_num_calls[c].adr_insn_idx) * 4L);
        a.insns[print_num_calls[c].adr_insn_idx] = enc_adr64(30, ret_byte_off);
        int32_t b_delta = (int32_t)((long)a.label_pc[print_num_calls[c].target_label] - (long)print_num_calls[c].b_insn_idx);
        a.insns[print_num_calls[c].b_insn_idx] = enc_b_rel(b_delta);
    }

    for (size_t c = 0; c < fn_call_count; c++) {
        size_t ret_pc = fn_calls[c].b_insn_idx + 1U;
        int32_t ret_byte_off = (int32_t)(((long)ret_pc - (long)fn_calls[c].adr_insn_idx) * 4L);
        a.insns[fn_calls[c].adr_insn_idx] = enc_adr64(30, ret_byte_off);
        int32_t b_delta = (int32_t)((long)a.label_pc[fn_calls[c].target_label] - (long)fn_calls[c].b_insn_idx);
        a.insns[fn_calls[c].b_insn_idx] = enc_b_rel(b_delta);
    }

    size_t code_bytes = a.count * 4U;
    size_t vars_offset = (CODE_OFFSET + code_bytes + 15U) & ~15ULL;
    size_t eff_vars = (var_count == 0) ? 1U : var_count;
    size_t vars_bytes = eff_vars * sizeof(int64_t);
    size_t arrs_offset = (vars_offset + vars_bytes + 15U) & ~15ULL;

    size_t arr_cursor = 0;
    for (size_t i = 0; i < arr_count; i++) {
        arrs[i].offset_in_data = arr_cursor;
        arr_cursor += (size_t)(arrs[i].len > 0 ? arrs[i].len : 1) * sizeof(int64_t);
    }

    size_t strs_offset = arrs_offset + arr_cursor;
    size_t str_cursor = 0;
    for (size_t s = 0; s < str_count; s++) {
        strs[s].offset_in_data = str_cursor;
        str_cursor += strs[s].len;
    }

    for (size_t r = 0; r < arr_ref_count; r++) {
        DataRefSite ar = arr_refs[r];
        size_t target_byte = arrs_offset + arrs[ar.item_idx].offset_in_data;
        int32_t rel_bytes = (int32_t)((long)target_byte - (long)(CODE_OFFSET + ar.adr_insn_idx * 4U));
        a.insns[ar.adr_insn_idx] = enc_adr64(22, rel_bytes);
        a.insns[ar.mov_len_idx] = enc_movz64(23, (uint16_t)arrs[ar.item_idx].len);
    }

    for (size_t ps = 0; ps < print_str_count; ps++) {
        DataRefSite sp = print_str_calls[ps];
        size_t target_byte = strs_offset + strs[sp.item_idx].offset_in_data;
        int32_t rel_bytes = (int32_t)((long)target_byte - (long)(CODE_OFFSET + sp.adr_insn_idx * 4U));
        a.insns[sp.adr_insn_idx] = enc_adr64(22, rel_bytes);
        a.insns[sp.mov_len_idx] = enc_movz64(23, (uint16_t)strs[sp.item_idx].len);
    }

    for (size_t fw = 0; fw < file_write_count; fw++) {
        FileWriteSite fws = file_write_calls[fw];
        size_t p_byte = strs_offset + strs[fws.path_sidx].offset_in_data;
        size_t d_byte = strs_offset + strs[fws.data_sidx].offset_in_data;
        int32_t p_rel = (int32_t)((long)p_byte - (long)(CODE_OFFSET + fws.adr_path_idx * 4U));
        int32_t d_rel = (int32_t)((long)d_byte - (long)(CODE_OFFSET + fws.adr_data_idx * 4U));
        a.insns[fws.adr_path_idx] = enc_adr64(21, p_rel);
        a.insns[fws.adr_data_idx] = enc_adr64(22, d_rel);
        a.insns[fws.mov_len_idx] = enc_movz64(23, (uint16_t)strs[fws.data_sidx].len);
    }

    size_t raw_size = strs_offset + str_cursor;
    size_t total_size = (raw_size + (PAGE_SIZE - 1U)) & ~(PAGE_SIZE - 1U);

    for (size_t f = 0; f < a.fixup_count; f++) {
        Fixup fx = a.fixups[f];
        if (fx.cond == -2) {
            int32_t rel_bytes = (int32_t)((long)vars_offset - (long)(CODE_OFFSET + fx.insn_idx * 4U));
            a.insns[fx.insn_idx] = enc_adr64(20, rel_bytes);
        } else {
            size_t target_pc = a.label_pc[fx.target_label];
            int32_t delta_insns = (int32_t)((long)target_pc - (long)fx.insn_idx);
            if (fx.cond == -1) {
                a.insns[fx.insn_idx] = enc_b_rel(delta_insns);
            } else {
                a.insns[fx.insn_idx] = enc_bcond_rel(delta_insns, (uint32_t)fx.cond);
            }
        }
    }

    uint8_t *elf = (uint8_t *)calloc(total_size, 1);
    if (!elf) {
        perror("calloc");
        asm_free(&a);
        return 1;
    }

    elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2; elf[5] = 1; elf[6] = 1; elf[7] = 0;
    elf[16] = 2;
    elf[18] = 0xb7; elf[19] = 0x00;
    elf[20] = 1;
    uint64_t entry = BASE_ADDR + CODE_OFFSET;
    uint64_t phoff = 64ULL;
    memcpy(&elf[24], &entry, 8);
    memcpy(&elf[32], &phoff, 8);
    elf[52] = 64; elf[54] = 56; elf[56] = 1;

    uint32_t p_type = 1, p_flags = 7;
    uint64_t p_offset = 0, p_vaddr = BASE_ADDR, p_paddr = BASE_ADDR;
    uint64_t p_filesz = total_size, p_memsz = total_size, p_align = PAGE_SIZE;
    memcpy(&elf[64], &p_type, 4);
    memcpy(&elf[68], &p_flags, 4);
    memcpy(&elf[72], &p_offset, 8);
    memcpy(&elf[80], &p_vaddr, 8);
    memcpy(&elf[88], &p_paddr, 8);
    memcpy(&elf[96], &p_filesz, 8);
    memcpy(&elf[104], &p_memsz, 8);
    memcpy(&elf[112], &p_align, 8);

    memcpy(&elf[CODE_OFFSET], a.insns, code_bytes);

    for (size_t idx = 0; idx < var_count; idx++) {
        memcpy(&elf[vars_offset + idx * sizeof(int64_t)], &vars[idx].init_val, sizeof(int64_t));
    }

    for (size_t i = 0; i < arr_count; i++) {
        size_t base = arrs_offset + arrs[i].offset_in_data;
        for (int k = 0; k < arrs[i].len; k++) {
            memcpy(&elf[base + (size_t)k * sizeof(int64_t)], &arrs[i].init_vals[k], sizeof(int64_t));
        }
    }

    for (size_t s = 0; s < str_count; s++) {
        memcpy(&elf[strs_offset + strs[s].offset_in_data], strs[s].data, strs[s].len);
        free(strs[s].data);
    }

    FILE *out = fopen(out_path, "wb");
    if (!out) {
        perror("[RinaturalScript] Gagal menulis file biner");
        free(elf);
        asm_free(&a);
        return 1;
    }
    fwrite(elf, 1, total_size, out);
    fclose(out);

    free(elf);
    asm_free(&a);
    printf("[RinaturalScript v0.6.0.09] Biner arm64 dibuat: %s (code=%zuB, raw=%zuB, elf=%zuB, %zu var, %zu arr, %zu func, %zu str)\n",
           out_path, code_bytes, raw_size, total_size, var_count, arr_count, func_count, str_count);
    return 0;
}
