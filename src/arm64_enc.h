#ifndef RTS_ARM64_ENC_H
#define RTS_ARM64_ENC_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    size_t insn_idx;
    int target_label;
    int cond; // -2 = ADR X20 to vars, -1 = unconditional B, >=0 = B.cond
} Fixup;

typedef struct {
    uint32_t *insns;
    size_t count;
    size_t cap;
    size_t label_pc[4096];
    int next_label;
    Fixup fixups[8192];
    size_t fixup_count;
} Asm;

void asm_init(Asm *a);
void asm_free(Asm *a);
void emit(Asm *a, uint32_t insn);
int new_label(Asm *a);
void bind_label(Asm *a, int lbl);
void add_fixup(Asm *a, int lbl, int cond);

uint32_t enc_movz64(uint32_t rd, uint16_t imm16);
uint32_t enc_mov_rr64(uint32_t rd, uint32_t rn);
uint32_t enc_add64_imm(uint32_t rd, uint32_t rn, uint16_t imm12);
uint32_t enc_sub64_imm(uint32_t rd, uint32_t rn, uint16_t imm12);
uint32_t enc_add_rrr64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_add_sp_r64(uint32_t rd, uint32_t rm);
uint32_t enc_sub_rrr64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_neg64(uint32_t rd, uint32_t rm);
uint32_t enc_mul_rrr64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_lsl64_imm(uint32_t rd, uint32_t rn, uint32_t shift);
uint32_t enc_sdiv64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_udiv64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_msub64(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra);
uint32_t enc_and_rrr64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_orr_rrr64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_eor_rrr64(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t enc_cmp_rr64(uint32_t rn, uint32_t rm);
uint32_t enc_b_rel(int32_t insn_delta);
uint32_t enc_bcond_rel(int32_t insn_delta, uint32_t cond);
uint32_t enc_ldr64_base(uint32_t rt, uint32_t rn);
uint32_t enc_str64_base(uint32_t rt, uint32_t rn);
uint32_t enc_stp_fp_lr_pre(void);
uint32_t enc_ldp_fp_lr_post(void);
uint32_t enc_adr64(uint32_t rd, int32_t byte_offset);
uint32_t enc_svc0(void);

void emit_load_u64(Asm *a, uint32_t rd, uint64_t u);
void emit_load_i64(Asm *a, uint32_t rd, int64_t val);
void emit_binop_reg(Asm *a, const char *op, uint32_t rd, uint32_t rn, uint32_t rm);

#endif
