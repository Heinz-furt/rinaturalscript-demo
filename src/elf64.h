#ifndef RTS_ELF64_H
#define RTS_ELF64_H

#include "arm64_enc.h"
#include <stddef.h>
#include <stdint.h>

#define PAGE_SIZE   0x1000ULL
#define BASE_ADDR   0x400000ULL
#define CODE_OFFSET 0x80ULL
#define MAX_VARS    128
#define MAX_FUNCS   64
#define MAX_PARAMS  4
#define MAX_STRS    256
#define MAX_ARRS    64
#define MAX_ARR_LEN 64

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
    size_t adr_path_idx;
    size_t adr_buf_idx;
    size_t mov_cap_idx;
    size_t adr_lr_idx;
    size_t b_idx;
    int path_sidx;
    int read_buf_offset;
    size_t read_cap;
    int target_label;
} FileReadSite;

typedef struct {
    size_t adr_ip_idx;
    size_t adr_req_idx;
    size_t mov_req_len_idx;
    size_t adr_buf_idx;
    size_t mov_buf_cap_idx;
    size_t adr_lr_idx;
    size_t b_idx;
    int ip_sidx;
    int req_sidx;
    int buf_offset;
    size_t buf_cap;
    int target_label;
} NetGetSite;

typedef struct {
    size_t adr_ip_idx;
    size_t adr_msg_idx;
    size_t mov_msg_len_idx;
    size_t adr_lr_idx;
    size_t b_idx;
    int ip_sidx;
    int msg_sidx;
    int target_label;
} NetSendSite;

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
);

#endif
