#include <stdio.h>
#include <string.h>
#include "../src/rtson_support.h"

int main(int argc, char **argv) {
    const char *rtson_path = (argc > 1) ? argv[1] : "config/ui.rtson";
    const char *json_path  = (argc > 2) ? argv[2] : "web/ui.json";

    RtsUiConfig cfg;
    rts_load_rtson_optional(rtson_path, &cfg);

    if (rts_export_ui_json(json_path, &cfg) != 0) {
        fprintf(stderr, "[rtson_sync] gagal menulis %s\n", json_path);
        return 1;
    }

    printf("[rtson_sync] OK -> %s (source=%s, %dx%d @ %dfps, theme=%s)\n",
           json_path,
           cfg.loaded_from_rtson ? "rtson" : "default",
           cfg.width, cfg.height, cfg.target_fps, cfg.theme);
    return 0;
}
