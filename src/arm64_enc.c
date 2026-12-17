#include "arm64_enc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INSNS 16384

void asm_init(Asm *a) {
    a->cap = MAX_INSNS;
    a->insns = (uint32_t *)calloc(a->cap, sizeof(uint32_t));
    a->count = 0;
    a->next_label = 0;
    a->fixup_count = 0;
}

void asm_free(Asm *a) {
    free(a->insns);
}

void emit(Asm *a, uint32_t insn) {
    if (a->count >= a->cap) {
        a->cap *= 2;
        a->insns = (uint32_t *)realloc(a->insns, a->cap * sizeof(uint32_t));
    }
    a->insns[a->count++] = insn;
}

int new_label(Asm *a) {
    if (a->next_label >= 4096) {
        fprintf(stderr, "[RinaturalScript] Terlalu banyak label.\n");
        exit(1);
    }
    return a->next_label++;
}

void bind_label(Asm *a, int lbl) {
    a->label_pc[lbl] = a->count;
}

void add_fixup(Asm *a, int lbl, int cond) {
    if (a->fixup_count >= 8192) {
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

uint32_t enc_movz64(uint32_t rd, uint16_t imm16) {
    return 0xd2800000U | ((uint32_t)imm16 << 5) | (rd & 0x1fU);
}

uint32_t enc_mov_rr64(uint32_t rd, uint32_t rn) {
    return 0xaa0003e0U | ((rn & 0x1fU) << 16) | (rd & 0x1fU);
}

uint32_t enc_add64_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
    return 0x91000000U | (((uint32_t)imm12 & 0xfffU) << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_sub64_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
    return 0xd1000000U | (((uint32_t)imm12 & 0xfffU) << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_add_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x8b000000U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_add_sp_r64(uint32_t rd, uint32_t rm) {
    return 0x8b2063e0U | ((rm & 0x1fU) << 16) | (rd & 0x1fU);
}

uint32_t enc_sub_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xcb000000U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_neg64(uint32_t rd, uint32_t rm) {
    return 0xcb0003e0U | ((rm & 0x1fU) << 16) | (rd & 0x1fU);
}

uint32_t enc_mul_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9b007c00U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_lsl64_imm(uint32_t rd, uint32_t rn, uint32_t shift) {
    uint32_t immr = (64U - (shift & 63U)) & 63U;
    uint32_t imms = 63U - (shift & 63U);
    return 0xd3400000U | (immr << 16) | (imms << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_sdiv64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9ac00c00U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_udiv64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9ac00800U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_msub64(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return 0x9b008000U | ((rm & 0x1fU) << 16) | ((ra & 0x1fU) << 10) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_and_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x8a000000U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_orr_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xaa000000U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_eor_rrr64(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xca000000U | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5) | (rd & 0x1fU);
}

uint32_t enc_cmp_rr64(uint32_t rn, uint32_t rm) {
    return 0xeb00001fU | ((rm & 0x1fU) << 16) | ((rn & 0x1fU) << 5);
}

uint32_t enc_b_rel(int32_t insn_delta) {
    uint32_t imm26 = (uint32_t)insn_delta & 0x03ffffffU;
    return 0x14000000U | imm26;
}

uint32_t enc_bcond_rel(int32_t insn_delta, uint32_t cond) {
    uint32_t imm19 = (uint32_t)insn_delta & 0x0007ffffU;
    return 0x54000000U | (imm19 << 5) | (cond & 0xfU);
}

uint32_t enc_ldr64_base(uint32_t rt, uint32_t rn) {
    return 0xf9400000U | ((rn & 0x1fU) << 5) | (rt & 0x1fU);
}

uint32_t enc_str64_base(uint32_t rt, uint32_t rn) {
    return 0xf9000000U | ((rn & 0x1fU) << 5) | (rt & 0x1fU);
}

uint32_t enc_stp_fp_lr_pre(void) {
    return 0xa9bf7bfdU;
}

uint32_t enc_ldp_fp_lr_post(void) {
    return 0xa8c17bfdU;
}

uint32_t enc_adr64(uint32_t rd, int32_t byte_offset) {
    uint32_t imm = (uint32_t)byte_offset;
    uint32_t immlo = imm & 0x3U;
    uint32_t immhi = (imm >> 2) & 0x7ffffU;
    return 0x10000000U | (immlo << 29) | (immhi << 5) | (rd & 0x1fU);
}

uint32_t enc_svc0(void) {
    return 0xd4000001U;
}

void emit_load_u64(Asm *a, uint32_t rd, uint64_t u) {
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

void emit_load_i64(Asm *a, uint32_t rd, int64_t val) {
    if (val >= 0) {
        emit_load_u64(a, rd, (uint64_t)val);
    } else {
        uint64_t pos = (val == INT64_MIN) ? (1ULL << 63) : (uint64_t)(-val);
        emit_load_u64(a, rd, pos);
        emit(a, enc_neg64(rd, rd));
    }
}

void emit_binop_reg(Asm *a, const char *op, uint32_t rd, uint32_t rn, uint32_t rm) {
    if (strcmp(op, "+") == 0 || strcmp(op, "+=") == 0) {
        emit(a, enc_add_rrr64(rd, rn, rm));
    } else if (strcmp(op, "-") == 0 || strcmp(op, "-=") == 0) {
        emit(a, enc_sub_rrr64(rd, rn, rm));
    } else if (strcmp(op, "*") == 0 || strcmp(op, "*=") == 0 || strcmp(op, "**") == 0) {
        emit(a, enc_mul_rrr64(rd, rn, rm));
    } else if (strcmp(op, "/") == 0 || strcmp(op, "/=") == 0) {
        emit(a, enc_sdiv64(rd, rn, rm));
    } else if (strcmp(op, "%") == 0) {
        emit(a, enc_sdiv64(17, rn, rm));
        emit(a, enc_msub64(rd, 17, rm, rn));
    } else if (strcmp(op, "&") == 0 || strcmp(op, "&&") == 0) {
        emit(a, enc_and_rrr64(rd, rn, rm));
    } else if (strcmp(op, "|") == 0 || strcmp(op, "||") == 0) {
        emit(a, enc_orr_rrr64(rd, rn, rm));
    } else if (strcmp(op, "^") == 0) {
        emit(a, enc_eor_rrr64(rd, rn, rm));
    } else if (strcmp(op, "<<") == 0) {
        emit(a, enc_add_rrr64(rd, rn, rn));
        (void)rm;
    }
}
