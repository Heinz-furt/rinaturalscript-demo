#ifndef RTSON_SUPPORT_H
#define RTSON_SUPPORT_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int width;
    int height;
    int target_fps;
    char theme[32];
    char title[64];
    int loaded_from_rtson;
} RtsUiConfig;

static inline void rts_ui_config_defaults(RtsUiConfig *cfg) {
    if (!cfg) return;
    cfg->width = 1280;
    cfg->height = 720;
    cfg->target_fps = 60;
    snprintf(cfg->theme, sizeof(cfg->theme), "default");
    snprintf(cfg->title, sizeof(cfg->title), "RinaturalScript Game");
    cfg->loaded_from_rtson = 0;
}

static inline void rts_trim_ws(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    size_t start = 0;
    while (s[start] == ' ' || s[start] == '\t') start++;
    if (start > 0) memmove(s, s + start, strlen(s + start) + 1);
}

/* Parser .rtson ringan & toleran: gagal/tidak ada file -> tetap pakai default (bukan fatal) */
static inline int rts_load_rtson_optional(const char *path, RtsUiConfig *cfg) {
    rts_ui_config_defaults(cfg);
    if (!path || !cfg) return 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "[rtson] info: '%s' tidak ada, pakai default internal\n", path);
        return 0;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        rts_trim_ws(line);
        if (line[0] == '\0' || line[0] == '#' || strncmp(line, "//", 2) == 0) continue;
        if (line[0] == '{' || line[0] == '}') continue;

        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';

        char key[128], val[256];
        snprintf(key, sizeof(key), "%s", line);
        snprintf(val, sizeof(val), "%s", colon + 1);
        rts_trim_ws(key);
        rts_trim_ws(val);

        size_t klen = strlen(key);
        if (klen >= 2 && key[0] == '"' && key[klen - 1] == '"') {
            key[klen - 1] = '\0';
            memmove(key, key + 1, klen - 1);
        }
        size_t vlen = strlen(val);
        if (vlen > 0 && val[vlen - 1] == ',') val[--vlen] = '\0';
        rts_trim_ws(val);
        vlen = strlen(val);
        if (vlen >= 2 && val[0] == '"' && val[vlen - 1] == '"') {
            val[vlen - 1] = '\0';
            memmove(val, val + 1, vlen - 1);
        }

        if (strcmp(key, "width") == 0) {
            int v = atoi(val);
            if (v >= 320 && v <= 7680) cfg->width = v;
        } else if (strcmp(key, "height") == 0) {
            int v = atoi(val);
            if (v >= 240 && v <= 4320) cfg->height = v;
        } else if (strcmp(key, "target_fps") == 0) {
            int v = atoi(val);
            if (v >= 15 && v <= 240) cfg->target_fps = v;
        } else if (strcmp(key, "theme") == 0 && val[0] != '\0') {
            snprintf(cfg->theme, sizeof(cfg->theme), "%s", val);
        } else if (strcmp(key, "title") == 0 && val[0] != '\0') {
            snprintf(cfg->title, sizeof(cfg->title), "%s", val);
        }
    }

    fclose(fp);
    cfg->loaded_from_rtson = 1;
    return 1;
}

/* Export ke JSON supaya UI Web bisa baca konfigurasi yang sama */
static inline int rts_export_ui_json(const char *out_json_path, const RtsUiConfig *cfg) {
    if (!out_json_path || !cfg) return -1;
    FILE *fp = fopen(out_json_path, "wb");
    if (!fp) return -1;
    fprintf(fp,
        "{\n"
        "  \"title\": \"%s\",\n"
        "  \"theme\": \"%s\",\n"
        "  \"viewport\": { \"width\": %d, \"height\": %d },\n"
        "  \"target_fps\": %d,\n"
        "  \"source\": \"%s\"\n"
        "}\n",
        cfg->title, cfg->theme, cfg->width, cfg->height, cfg->target_fps,
        cfg->loaded_from_rtson ? "rtson" : "default"
    );
    fclose(fp);
    return 0;
}

#endif
