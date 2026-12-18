#ifndef RTS_NNR_H
#define RTS_NNR_H

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static inline void rts_nnr_trim(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) s[--len] = '\0';
    size_t start = 0;
    while (s[start] && isspace((unsigned char)s[start])) start++;
    if (start > 0) memmove(s, s + start, strlen(s + start) + 1);
}

/* Rewrite pola natural opsional: "a + b = r" -> "r = a + b" (tanpa menyentuh "==" atau string literal) */
static inline int rts_desugar_nnr_line(const char *src, char *dst, size_t cap) {
    if (!src || !dst || cap == 0) return 0;

    const char *p = src;
    while (*p == ' ' || *p == '\t') p++;

    if (*p == '\0' || *p == '#' || (p[0] == '/' && p[1] == '/')) {
        snprintf(dst, cap, "%s", src);
        return 0;
    }

    int in_quote = 0;
    const char *eq = NULL;
    for (const char *q = p; *q; q++) {
        if (*q == '"' && (q == p || q[-1] != '\\')) in_quote = !in_quote;
        if (!in_quote && *q == '=') {
            if (q[1] == '=') { eq = NULL; break; }
            if (q > p && (q[-1] == '!' || q[-1] == '<' || q[-1] == '>' ||
                          q[-1] == '+' || q[-1] == '-' || q[-1] == '*' || q[-1] == '/')) {
                eq = NULL;
                break;
            }
            eq = q;
        }
    }

    if (!eq) {
        snprintf(dst, cap, "%s", src);
        return 0;
    }

    in_quote = 0;
    const char *op = NULL;
    for (const char *q = p; q < eq; q++) {
        if (*q == '"' && (q == p || q[-1] != '\\')) in_quote = !in_quote;
        if (!in_quote && (*q == '+' || *q == '-')) op = q;
    }

    if (!op) {
        snprintf(dst, cap, "%s", src);
        return 0;
    }

    char lhs_a[128], lhs_b[128], rhs_r[128];
    size_t len_a = (size_t)(op - p);
    size_t len_b = (size_t)(eq - (op + 1));
    const char *r_start = eq + 1;
    while (*r_start == ' ' || *r_start == '\t') r_start++;

    if (len_a == 0 || len_b == 0 || *r_start == '\0' ||
        len_a >= sizeof(lhs_a) || len_b >= sizeof(lhs_b)) {
        snprintf(dst, cap, "%s", src);
        return 0;
    }

    memcpy(lhs_a, p, len_a); lhs_a[len_a] = '\0';
    memcpy(lhs_b, op + 1, len_b); lhs_b[len_b] = '\0';
    snprintf(rhs_r, sizeof(rhs_r), "%s", r_start);

    rts_nnr_trim(lhs_a);
    rts_nnr_trim(lhs_b);
    rts_nnr_trim(rhs_r);

    if (lhs_a[0] == '\0' || lhs_b[0] == '\0' || rhs_r[0] == '\0') {
        snprintf(dst, cap, "%s", src);
        return 0;
    }

    if (strpbrk(rhs_r, " \t+-*/=<>!")) {
        snprintf(dst, cap, "%s", src);
        return 0;
    }

    size_t indent = (size_t)(p - src);
    char pad[64];
    if (indent >= sizeof(pad)) indent = sizeof(pad) - 1;
    memcpy(pad, src, indent); pad[indent] = '\0';

    snprintf(dst, cap, "%s%s = %s %c %s", pad, rhs_r, lhs_a, *op, lhs_b);
    return 1;
}

#endif
