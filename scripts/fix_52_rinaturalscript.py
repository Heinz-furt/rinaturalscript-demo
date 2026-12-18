#!/usr/bin/env python3
import pathlib, re, shutil, sys

root = pathlib.Path.home() / "rinaturalscript-c"
src = root / "src"
mk_path = root / "Makefile"
gi_path = root / ".gitignore"

if not src.exists():
    print("ERROR: ~/rinaturalscript-c/src tidak ditemukan", file=sys.stderr)
    sys.exit(1)

bak_dir = root / ".bak_fix52"
bak_dir.mkdir(exist_ok=True)
for f in list(src.glob("*.c")) + list(src.glob("*.h")) + ([mk_path] if mk_path.exists() else []):
    shutil.copy2(f, bak_dir / f.name)

for junk in ("main.c.bak", "main.c.pre_v008_var"):
    jf = src / junk
    if jf.exists():
        shutil.move(str(jf), str(bak_dir / junk))

gi_entries = [".bak_fix52/", ".bak_local/", "*.bak", "*.bak_fix", "*.pre_v008_var", "*.o", "rtsc", "rts_bin", "*.d"]
existing_gi = gi_path.read_text(encoding="utf-8", errors="replace") if gi_path.exists() else ""
gi_lines = set(existing_gi.splitlines())
added_gi = [e for e in gi_entries if e not in gi_lines]
if added_gi:
    sep = "" if (not existing_gi or existing_gi.endswith("\n")) else "\n"
    gi_path.write_text(existing_gi + sep + "\n".join(added_gi) + "\n", encoding="utf-8")

if mk_path.exists():
    mk = mk_path.read_text(encoding="utf-8", errors="replace")
    for flag in ("-Wall", "-Wextra", "-Wshadow", "-Wconversion", "-MMD", "-MP"):
        if flag not in mk:
            mk = re.sub(r'(CFLAGS\s*[?:+]?=.*)', rf'\1 {flag}', mk, count=1)
    if "-include $(DEPS)" not in mk and ".d" not in mk:
        mk += "\nDEPS := $(wildcard src/*.d)\n-include $(DEPS)\n"
    mk_path.write_text(mk, encoding="utf-8")

hdr = src / "rts_hardening.h"
hdr.write_text('''#ifndef RTS_HARDENING_H
#define RTS_HARDENING_H

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef RTS_MAX_CALL_SITES
#define RTS_MAX_CALL_SITES 512
#endif

#ifndef RTS_MAX_RECURSION_DEPTH
#define RTS_MAX_RECURSION_DEPTH 256
#endif

typedef struct {
    size_t site_offset;
    size_t target_offset;
    int kind;
} RtsCallSite;

static inline void rts_rtrim_crlf(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\\n' || s[n - 1] == '\\r' || s[n - 1] == ' ' || s[n - 1] == '\\t')) {
        s[--n] = '\\0';
    }
}

static inline size_t rts_unescape_literal(const char *src, char *dst, size_t cap) {
    if (!src || !dst || cap == 0) return 0;
    size_t i = 0, o = 0;
    while (src[i] != '\\0' && o + 1 < cap) {
        if (src[i] == '\\\\' && src[i + 1] != '\\0') {
            i++;
            switch (src[i]) {
                case 'n':  dst[o++] = '\\n'; break;
                case 'r':  dst[o++] = '\\r'; break;
                case 't':  dst[o++] = '\\t'; break;
                case '\\\\': dst[o++] = '\\\\'; break;
                case '"':  dst[o++] = '"';  break;
                default:   dst[o++] = src[i]; break;
            }
            i++;
        } else {
            dst[o++] = src[i++];
        }
    }
    dst[o] = '\\0';
    return o;
}

static inline int rts_is_comment_or_blank(const char *line, int *in_block_comment) {
    if (!line) return 1;
    const char *p = line;
    while (*p == ' ' || *p == '\\t' || *p == '\\r' || *p == '\\n') p++;
    if (*p == '\\0') return 1;
    if (in_block_comment && *in_block_comment) {
        const char *end = strstr(p, "*/");
        if (end) {
            *in_block_comment = 0;
            return rts_is_comment_or_blank(end + 2, in_block_comment);
        }
        return 1;
    }
    if (p[0] == '#') return 1;
    if (p[0] == '/' && p[1] == '/') return 1;
    if (p[0] == '/' && p[1] == '*') {
        const char *end = strstr(p + 2, "*/");
        if (!end && in_block_comment) *in_block_comment = 1;
        return 1;
    }
    return 0;
}

static inline int rts_div_safe_i64(int64_t a, int64_t b, int64_t *out) {
    if (b == 0 || (a == INT64_MIN && b == -1)) return -1;
    if (out) *out = a / b;
    return 0;
}

static inline int rts_mod_safe_i64(int64_t a, int64_t b, int64_t *out) {
    if (b == 0 || (a == INT64_MIN && b == -1)) return -1;
    if (out) *out = a % b;
    return 0;
}

static inline ssize_t rts_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, p + done, len - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) break;
        done += (size_t)w;
    }
    return (ssize_t)done;
}

static inline int rts_bounds_ok(size_t idx, size_t len) {
    return idx < len;
}

static inline int rts_recursion_enter(int *depth) {
    if (!depth) return -1;
    if (*depth >= RTS_MAX_RECURSION_DEPTH) return -1;
    (*depth)++;
    return 0;
}

static inline void rts_recursion_exit(int *depth) {
    if (depth && *depth > 0) (*depth)--;
}

#endif
''', encoding="utf-8")

main_c = src / "main.c"
if main_c.exists():
    code = main_c.read_text(encoding="utf-8", errors="replace")
    if '#include "rts_hardening.h"' not in code:
        code = '#include "rts_hardening.h"\n' + code
    code = re.sub(r'\bstrcpy\s*\(([^,]+),\s*([^)]+)\)', r'snprintf(\1, sizeof(\1), "%s", \2)', code)
    lines = code.splitlines()
    if len(lines) >= 1445:
        print(f"INFO src/main.c:1445 -> {lines[1444]}")
    main_c.write_text(code, encoding="utf-8")

report = root / "AUDIT_52_REPORT.txt"
findings = []
for f in sorted(src.glob("*.c")):
    txt = f.read_text(encoding="utf-8", errors="replace")
    for pat, label in [
        (r'\(\{', "GCC statement expr ({...})"),
        (r'print_num_calls', "Call-site sharing print_num_calls"),
        (r'desugar_rtson_line', "Urutan desugar_rtson_line vs komentar"),
        (r'0x400080|PT_LOAD', "ELF64 layout/alignment"),
        (r'/data/data/com\.termux', "Hardcoded Termux path"),
    ]:
        for m in re.finditer(pat, txt):
            line_no = txt[:m.start()].count("\n") + 1
            findings.append(f"{f.name}:{line_no} -> {label}")

report.write_text("\n".join(findings) + "\n", encoding="utf-8")
print(f"DONE. Backup: {bak_dir} | Report: {report} ({len(findings)} hits)")
