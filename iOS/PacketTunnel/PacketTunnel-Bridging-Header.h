#import "approutecore.h"
#import <arpa/inet.h>
#import <netinet/in.h>
#import <resolv.h>
#import <stddef.h>
#import <string.h>

/// Reads the current iOS system DNS resolver IP addresses via libresolv (res_9_ninit/res_9_getservers),
/// skipping loopback and AppRoute's own tunnel DNS endpoints, and writes a comma-separated list into `out`.
static inline int approute_ios_system_dns(char *out, size_t outCap) {
    if (!out || outCap == 0) {
        return 0;
    }
    out[0] = '\0';

    struct __res_9_state state;
    memset(&state, 0, sizeof(state));
    if (res_9_ninit(&state) != 0) {
        return 0;
    }

    union res_9_sockaddr_union servers[10];
    int count = res_9_getservers(&state, servers, 10);
    res_9_ndestroy(&state);

    size_t used = 0;
    int written = 0;
    for (int i = 0; i < count; i++) {
        char addrBuf[INET6_ADDRSTRLEN];
        addrBuf[0] = '\0';
        int family = servers[i].sin.sin_family;
        if (family == AF_INET) {
            if (!inet_ntop(AF_INET, &servers[i].sin.sin_addr, addrBuf, sizeof(addrBuf))) {
                continue;
            }
            if (strncmp(addrBuf, "127.", 4) == 0 || strcmp(addrBuf, "0.0.0.0") == 0 ||
                strcmp(addrBuf, "198.18.0.2") == 0) {
                continue;
            }
        } else if (family == AF_INET6) {
            if (!inet_ntop(AF_INET6, &servers[i].sin6.sin6_addr, addrBuf, sizeof(addrBuf))) {
                continue;
            }
            if (strcmp(addrBuf, "::1") == 0 || strcmp(addrBuf, "::") == 0 ||
                strcmp(addrBuf, "fd00:198:18::2") == 0) {
                continue;
            }
        } else {
            continue;
        }
        size_t len = strlen(addrBuf);
        size_t need = len + (written > 0 ? 1 : 0);
        if (used + need + 1 > outCap) {
            break;
        }
        if (written > 0) {
            out[used++] = ',';
        }
        memcpy(out + used, addrBuf, len);
        used += len;
        out[used] = '\0';
        written++;
    }
    return written;
}
