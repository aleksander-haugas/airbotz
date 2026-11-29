#include "config.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

static char *trim(char *s) {
    char *e;
    while (isspace((unsigned char)*s)) s++;
    e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
    return s;
}

int config_load(const char *path, struct ab_config *c) {
    FILE *f;
    char line[1024];
    unsigned seen = 0;

    if (!path || !c) return -1;
    memset(c, 0, sizeof(*c));
    snprintf(c->ssh_log, sizeof(c->ssh_log), "/var/log/auth.log");
    snprintf(c->log_file, sizeof(c->log_file), "/var/log/airbotz.log");
    snprintf(c->storage_dir, sizeof(c->storage_dir), "/var/db/airbotz");
    snprintf(c->socket_path, sizeof(c->socket_path), "/var/run/airbotz.sock");
    snprintf(c->pf_temp_table, sizeof(c->pf_temp_table), "airbotz_temp");
    snprintf(c->pf_perm_table, sizeof(c->pf_perm_table), "airbotz_perm");
    c->poll_interval = 1;
    c->enable_pf = 1;

    f = fopen(path, "r");
    if (!f) return -1;

    while (fgets(line, sizeof(line), f)) {
        char *p, *eq, *k, *v;
        unsigned bit;

        /*
         * A full buffer without a newline may be a truncated line. Peek one
         * byte: EOF means a valid final line without newline; any byte means
         * the physical line exceeded our limit and must be rejected.
         */
        if (!strchr(line, '\\n')) {
            int ch = fgetc(f);
            if (ch != EOF) {
                while (ch != '\\n' && ch != EOF)
                    ch = fgetc(f);
                fclose(f);
                return -1;
            }
            if (ferror(f)) {
                fclose(f);
                return -1;
            }
        }

        p = trim(line);
        if (!*p || *p == '#') continue;
        eq = strchr(p, '=');
        if (!eq) { fclose(f); return -1; }
        *eq = '\0';
        k = trim(p);
        v = trim(eq + 1);

        if (!strcmp(k, "ssh_log")) {\n            bit = 1u << 0;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            if (strlen(v) >= sizeof(c->ssh_log)) { fclose(f); return -1; }
            snprintf(c->ssh_log, sizeof(c->ssh_log), "%s", v);
        } else if (!strcmp(k, "log_file")) {\n            bit = 1u << 1;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            if (strlen(v) >= sizeof(c->log_file)) { fclose(f); return -1; }
            snprintf(c->log_file, sizeof(c->log_file), "%s", v);
        } else if (!strcmp(k, "storage_dir")) {\n            bit = 1u << 2;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            if (strlen(v) >= sizeof(c->storage_dir) || v[0] != '/') { fclose(f); return -1; }
            snprintf(c->storage_dir, sizeof(c->storage_dir), "%s", v);
        } else if (!strcmp(k, "socket_path")) {\n            bit = 1u << 3;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            if (strlen(v) >= sizeof(c->socket_path) || v[0] != '/') { fclose(f); return -1; }
            snprintf(c->socket_path, sizeof(c->socket_path), "%s", v);
        } else if (!strcmp(k, "pf_temp_table")) {\n            bit = 1u << 4;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            if (strlen(v) >= sizeof(c->pf_temp_table)) { fclose(f); return -1; }
            snprintf(c->pf_temp_table, sizeof(c->pf_temp_table), "%s", v);
        } else if (!strcmp(k, "pf_perm_table")) {\n            bit = 1u << 5;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            if (strlen(v) >= sizeof(c->pf_perm_table)) { fclose(f); return -1; }
            snprintf(c->pf_perm_table, sizeof(c->pf_perm_table), "%s", v);
        } else if (!strcmp(k, "poll_interval")) {\n            bit = 1u << 6;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            char *end;
            unsigned long x = strtoul(v, &end, 10);
            if (*end || x < 1 || x > 60) { fclose(f); return -1; }
            c->poll_interval = (unsigned)x;
        } else if (!strcmp(k, "enable_pf")) {\n            bit = 1u << 7;\n            if (seen & bit) { fclose(f); return -1; }\n            seen |= bit;\n            if (!strcmp(v, "true")) c->enable_pf = 1;
            else if (!strcmp(v, "false")) c->enable_pf = 0;
            else { fclose(f); return -1; }
        } else {
            fclose(f);
            return -1;
        }
    }

    if (ferror(f)) { fclose(f); return -1; }
    fclose(f);
    return c->ssh_log[0] && c->log_file[0] && c->storage_dir[0] &&
           c->socket_path[0] && c->pf_temp_table[0] && c->pf_perm_table[0] ? 0 : -1;
}
