#include "elf64.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int build_and_write_elf64(
    const char *out_path,
    Asm *a,
    VarSlot *vars, size_t var_count,
    ArrSlot *arrs, size_t arr_count,
    StrLit *strs, size_t str_count,
    CallSite *print_num_calls, size_t print_num_count,
    DataRefSite *print_str_calls, size_t print_str_count,
    FileWriteSite *file_write_calls, size_t file_write_count,
    FileReadSite *file_read_calls, size_t file_read_count,
    NetGetSite *net_get_calls, size_t net_get_count,
    NetSendSite *net_send_calls, size_t net_send_count,
    size_t read_pool_bytes,
    DataRefSite *arr_refs, size_t arr_ref_count,
    CallSite *fn_calls, size_t fn_call_count
) {
    for (size_t c = 0; c < print_num_count; c++) {
        size_t ret_pc = print_num_calls[c].b_insn_idx + 1U;
        int32_t ret_byte_off = (int32_t)(((long)ret_pc - (long)print_num_calls[c].adr_insn_idx) * 4L);
        a->insns[print_num_calls[c].adr_insn_idx] = enc_adr64(30, ret_byte_off);
        int32_t b_delta = (int32_t)((long)a->label_pc[print_num_calls[c].target_label] - (long)print_num_calls[c].b_insn_idx);
        a->insns[print_num_calls[c].b_insn_idx] = enc_b_rel(b_delta);
    }

    for (size_t c = 0; c < fn_call_count; c++) {
        size_t ret_pc = fn_calls[c].b_insn_idx + 1U;
        int32_t ret_byte_off = (int32_t)(((long)ret_pc - (long)fn_calls[c].adr_insn_idx) * 4L);
        a->insns[fn_calls[c].adr_insn_idx] = enc_adr64(30, ret_byte_off);
        int32_t b_delta = (int32_t)((long)a->label_pc[fn_calls[c].target_label] - (long)fn_calls[c].b_insn_idx);
        a->insns[fn_calls[c].b_insn_idx] = enc_b_rel(b_delta);
    }

    size_t code_bytes = a->count * 4U;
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

    size_t read_pool_offset = (strs_offset + str_cursor + 15U) & ~15ULL;
    size_t eff_read_pool = (read_pool_bytes == 0) ? 16U : read_pool_bytes;

    for (size_t r = 0; r < arr_ref_count; r++) {
        DataRefSite ar = arr_refs[r];
        size_t target_byte = arrs_offset + arrs[ar.item_idx].offset_in_data;
        int32_t rel_bytes = (int32_t)((long)target_byte - (long)(CODE_OFFSET + ar.adr_insn_idx * 4U));
        a->insns[ar.adr_insn_idx] = enc_adr64(22, rel_bytes);
        a->insns[ar.mov_len_idx] = enc_movz64(23, (uint16_t)arrs[ar.item_idx].len);
    }

    for (size_t ps = 0; ps < print_str_count; ps++) {
        DataRefSite sp = print_str_calls[ps];
        size_t target_byte = strs_offset + strs[sp.item_idx].offset_in_data;
        int32_t rel_bytes = (int32_t)((long)target_byte - (long)(CODE_OFFSET + sp.adr_insn_idx * 4U));
        a->insns[sp.adr_insn_idx] = enc_adr64(22, rel_bytes);
        a->insns[sp.mov_len_idx] = enc_movz64(23, (uint16_t)strs[sp.item_idx].len);
    }

    for (size_t fw = 0; fw < file_write_count; fw++) {
        FileWriteSite fws = file_write_calls[fw];
        size_t p_byte = strs_offset + strs[fws.path_sidx].offset_in_data;
        size_t d_byte = strs_offset + strs[fws.data_sidx].offset_in_data;
        int32_t p_rel = (int32_t)((long)p_byte - (long)(CODE_OFFSET + fws.adr_path_idx * 4U));
        int32_t d_rel = (int32_t)((long)d_byte - (long)(CODE_OFFSET + fws.adr_data_idx * 4U));
        a->insns[fws.adr_path_idx] = enc_adr64(21, p_rel);
        a->insns[fws.adr_data_idx] = enc_adr64(22, d_rel);
        a->insns[fws.mov_len_idx] = enc_movz64(23, (uint16_t)strs[fws.data_sidx].len);
    }

    for (size_t fr = 0; fr < file_read_count; fr++) {
        FileReadSite frs = file_read_calls[fr];
        size_t p_byte = strs_offset + strs[frs.path_sidx].offset_in_data;
        size_t b_byte = read_pool_offset + (size_t)frs.read_buf_offset;
        int32_t p_rel = (int32_t)((long)p_byte - (long)(CODE_OFFSET + frs.adr_path_idx * 4U));
        int32_t b_rel = (int32_t)((long)b_byte - (long)(CODE_OFFSET + frs.adr_buf_idx * 4U));
        a->insns[frs.adr_path_idx] = enc_adr64(21, p_rel);
        a->insns[frs.adr_buf_idx] = enc_adr64(22, b_rel);
        a->insns[frs.mov_cap_idx] = enc_movz64(23, (uint16_t)frs.read_cap);
        size_t ret_pc = frs.b_idx + 1U;
        int32_t ret_byte_off = (int32_t)(((long)ret_pc - (long)frs.adr_lr_idx) * 4L);
        a->insns[frs.adr_lr_idx] = enc_adr64(30, ret_byte_off);
        int32_t b_delta = (int32_t)((long)a->label_pc[frs.target_label] - (long)frs.b_idx);
        a->insns[frs.b_idx] = enc_b_rel(b_delta);
    }

    for (size_t ng = 0; ng < net_get_count; ng++) {
        NetGetSite ngs = net_get_calls[ng];
        size_t ip_byte = strs_offset + strs[ngs.ip_sidx].offset_in_data;
        size_t req_byte = strs_offset + strs[ngs.req_sidx].offset_in_data;
        size_t buf_byte = read_pool_offset + (size_t)ngs.buf_offset;
        int32_t ip_rel = (int32_t)((long)ip_byte - (long)(CODE_OFFSET + ngs.adr_ip_idx * 4U));
        int32_t req_rel = (int32_t)((long)req_byte - (long)(CODE_OFFSET + ngs.adr_req_idx * 4U));
        int32_t buf_rel = (int32_t)((long)buf_byte - (long)(CODE_OFFSET + ngs.adr_buf_idx * 4U));
        a->insns[ngs.adr_ip_idx] = enc_adr64(21, ip_rel);
        a->insns[ngs.adr_req_idx] = enc_adr64(22, req_rel);
        a->insns[ngs.mov_req_len_idx] = enc_movz64(23, (uint16_t)strs[ngs.req_sidx].len);
        a->insns[ngs.adr_buf_idx] = enc_adr64(24, buf_rel);
        a->insns[ngs.mov_buf_cap_idx] = enc_movz64(25, (uint16_t)ngs.buf_cap);
        size_t ret_pc = ngs.b_idx + 1U;
        int32_t ret_byte_off = (int32_t)(((long)ret_pc - (long)ngs.adr_lr_idx) * 4L);
        a->insns[ngs.adr_lr_idx] = enc_adr64(30, ret_byte_off);
        int32_t b_delta = (int32_t)((long)a->label_pc[ngs.target_label] - (long)ngs.b_idx);
        a->insns[ngs.b_idx] = enc_b_rel(b_delta);
    }

    for (size_t ns = 0; ns < net_send_count; ns++) {
        NetSendSite nss = net_send_calls[ns];
        size_t ip_byte = strs_offset + strs[nss.ip_sidx].offset_in_data;
        size_t msg_byte = strs_offset + strs[nss.msg_sidx].offset_in_data;
        int32_t ip_rel = (int32_t)((long)ip_byte - (long)(CODE_OFFSET + nss.adr_ip_idx * 4U));
        int32_t msg_rel = (int32_t)((long)msg_byte - (long)(CODE_OFFSET + nss.adr_msg_idx * 4U));
        a->insns[nss.adr_ip_idx] = enc_adr64(21, ip_rel);
        a->insns[nss.adr_msg_idx] = enc_adr64(22, msg_rel);
        a->insns[nss.mov_msg_len_idx] = enc_movz64(23, (uint16_t)strs[nss.msg_sidx].len);
        size_t ret_pc = nss.b_idx + 1U;
        int32_t ret_byte_off = (int32_t)(((long)ret_pc - (long)nss.adr_lr_idx) * 4L);
        a->insns[nss.adr_lr_idx] = enc_adr64(30, ret_byte_off);
        int32_t b_delta = (int32_t)((long)a->label_pc[nss.target_label] - (long)nss.b_idx);
        a->insns[nss.b_idx] = enc_b_rel(b_delta);
    }

    size_t raw_size = read_pool_offset + eff_read_pool;
    size_t total_size = (raw_size + (PAGE_SIZE - 1U)) & ~(PAGE_SIZE - 1U);

    for (size_t f = 0; f < a->fixup_count; f++) {
        Fixup fx = a->fixups[f];
        if (fx.cond == -2) {
            int32_t rel_bytes = (int32_t)((long)vars_offset - (long)(CODE_OFFSET + fx.insn_idx * 4U));
            a->insns[fx.insn_idx] = enc_adr64(20, rel_bytes);
        } else {
            size_t target_pc = a->label_pc[fx.target_label];
            int32_t delta_insns = (int32_t)((long)target_pc - (long)fx.insn_idx);
            if (fx.cond == -1) {
                a->insns[fx.insn_idx] = enc_b_rel(delta_insns);
            } else {
                a->insns[fx.insn_idx] = enc_bcond_rel(delta_insns, (uint32_t)fx.cond);
            }
        }
    }

    uint8_t *elf = (uint8_t *)calloc(total_size, 1);
    if (!elf) {
        perror("calloc");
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

    memcpy(&elf[CODE_OFFSET], a->insns, code_bytes);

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
        return 1;
    }
    fwrite(elf, 1, total_size, out);
    fclose(out);

    free(elf);
    printf("[RinaturalScript v0.07.00] Biner arm64 dibuat: %s (code=%zuB, raw=%zuB, elf=%zuB, %zu var, %zu arr, %zu str)\n",
           out_path, code_bytes, raw_size, total_size, var_count, arr_count, str_count);
    return 0;
}
