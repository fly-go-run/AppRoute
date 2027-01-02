// Native client smoke test for the same blocking fd contract used by Swift.
#include "rabbo_rust.h"
#include <arpa/inet.h>
#include <assert.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <signal.h>
#include <poll.h>
#include <stdio.h>
#include <stddef.h>

// ABI1: the option structs as ffi.rs pins them (LP64), and the Tailscale
// backend's functions as the callbacks the core takes (never called here).
_Static_assert(sizeof(ArCoreOptions) == 56, "ArCoreOptions size");
_Static_assert(offsetof(ArCoreOptions, flags) == 4 && offsetof(ArCoreOptions, home) == 8 &&
               offsetof(ArCoreOptions, sources) == 16 && offsetof(ArCoreOptions, tailnet) == 24 &&
               offsetof(ArCoreOptions, tailnet_dial) == 32 && offsetof(ArCoreOptions, tailnet_dns) == 40 &&
               offsetof(ArCoreOptions, line_probe) == 48, "ArCoreOptions layout");
_Static_assert(sizeof(ArFlowOptions) == 72, "ArFlowOptions size");
_Static_assert(offsetof(ArFlowOptions, mode) == 4 && offsetof(ArFlowOptions, process) == 8 &&
               offsetof(ArFlowOptions, path) == 16 && offsetof(ArFlowOptions, user) == 24 &&
               offsetof(ArFlowOptions, token) == 32 && offsetof(ArFlowOptions, hint_host) == 40 &&
               offsetof(ArFlowOptions, hint_ip) == 48 && offsetof(ArFlowOptions, source_port) == 56 &&
               offsetof(ArFlowOptions, hint_port) == 58 && offsetof(ArFlowOptions, reserved) == 60 &&
               offsetof(ArFlowOptions, open_errno) == 64,
               "ArFlowOptions layout");

#define FLOW(m, u) (&(ArFlowOptions){.struct_size = sizeof(ArFlowOptions), .mode = (m), \
                                     .process = "", .path = "", .user = (u)})

// A blocked flow is taken and closed. An error would read as "core unavailable".
static void blocked(const ArCore *core, uint16_t port, const char *user) {
    char ch;
    int fd = ar_core_open_tcp(core, "127.0.0.1", port, FLOW(AR_FLOW_RULES, user));
    assert(fd >= 0);
    assert(read(fd, &ch, 1) == 0);
    close(fd);
}

int main(void) {
    (void)sizeof((ArTailnetDial){ArTsDial});
    (void)sizeof((ArTailnetDns){ArTsDNS});
    (void)sizeof((ArLineProbe){ArMacLine});
    alarm(12);
#ifdef __APPLE__
    signal(SIGPIPE, SIG_DFL);
#endif
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    assert(bind(server, (struct sockaddr *)&addr, len) == 0);
    assert(listen(server, 1) == 0);
    assert(getsockname(server, (struct sockaddr *)&addr, &len) == 0);
    uint16_t port = ntohs(addr.sin_port);
    assert(!ar_core_start("bad", NULL));
    ArCore *core = ar_core_start("{\"version\":1,\"rules\":\"IN-USER,com.test,DIRECT\"}", NULL);
    assert(core);
    char *report = ar_core_preview(core,"example.test",443,"","","com.test",false,false,false);
    assert(report && strstr(report,"IN-USER") && strstr(report,"direct"));
    ar_string_free(report);
    assert(ar_core_open_tcp(core,"127.0.0.1",port,FLOW(AR_FLOW_DIRECT_RESTORE,"other")) == -1);
    assert(ar_core_open_udp(core,FLOW(3,"other")) == -1);
    ArFlowOptions old = *FLOW(AR_FLOW_RULES,"com.test");
    old.struct_size = 48;
    assert(ar_core_open_udp(core,&old) == -1);
    assert(ar_core_select(core, "unknown", "DIRECT") == -1);
    char status[1024] = {0};
    size_t size = ar_core_status(core, NULL, 0);
    assert(size > 1 && size < sizeof(status));
    assert(ar_core_status(core, status, 1) == size && !status[0]);
    assert(ar_core_status(core, status, sizeof(status)) == size);
    assert(strlen(status)+1 == size && strstr(status, "activeFlows"));
    assert(!ar_tun_start(core, 40, "", "", "", false));
    ArTun *tun = ar_tun_start(core, 1500, "", "", "com.test", false);
    assert(tun);
    uint8_t batch[1600] = {4, 20};
    assert(ar_tun_inject(tun, batch, sizeof(batch)) == -1);
    assert(ar_tun_read(tun, batch, sizeof(batch), 1) == 0);
    ar_tun_stop(tun);
    assert(ar_core_apply(core, "{}", NULL) == -1);
    assert(ar_core_open_tcp(core, "127.0.0.1", port, FLOW(AR_FLOW_STRICT, "com.test")) == -1);
    blocked(core, port, "other");
    int app = ar_core_open_tcp(core, "127.0.0.1", port, FLOW(AR_FLOW_RULES, "com.test"));
    assert(app >= 0);
    int peer = accept(server, NULL, NULL);
    assert(peer >= 0);
    assert(ar_core_apply(core, "{\"version\":1,\"rules\":\"MATCH,REJECT\"}", NULL) == 0);
    blocked(core, port, "com.test");
    char ch;
    assert(write(app, "a", 1) == 1 && read(peer, &ch, 1) == 1 && ch == 'a');
    assert(write(peer, "b", 1) == 1 && read(app, &ch, 1) == 1 && ch == 'b');
    ar_core_stop(core);
    assert(read(app, &ch, 1) == 0);
    close(app);
    close(peer);
#ifdef __APPLE__
    // No Go signal handlers in this standalone host. Closing the app
    // under a live download must not signal the embedding process.
    core = ar_core_start("{\"version\":1,\"rules\":\"MATCH,DIRECT\"}", NULL);
    assert(core);
    for (int n = 0; n < 20; n++) {
        app = ar_core_open_tcp(core, "127.0.0.1", port, FLOW(AR_FLOW_RULES, ""));
        assert(app >= 0);
        peer = accept(server, NULL, NULL);
        assert(peer >= 0);
        int one = 1;
        assert(!setsockopt(peer, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)));
        assert(write(peer, "x", 1) == 1 && read(app, &ch, 1) == 1);
        close(app);
        usleep(5000);
        char bytes[65536] = {0};
        (void)write(peer, bytes, sizeof(bytes));
        usleep(15000);
        close(peer);
    }
    ar_core_stop(core);
    char config[512];
    snprintf(config,sizeof(config),"{\"version\":1,\"nodes\":[{\"name\":\"hold\",\"type\":\"http\",\"server\":\"127.0.0.1\",\"port\":%u}],\"rules\":\"MATCH,hold\"}",(unsigned)port);
    core = ar_core_start(config, NULL);
    assert(core);
    app = ar_core_open_tcp(core, "end.test", 443, FLOW(AR_FLOW_RULES, ""));
    assert(app >= 0);
    peer = accept(server, NULL, NULL);
    assert(peer >= 0);
    assert(read(peer, batch, sizeof(batch)) > 0);
    struct pollfd pending = {.fd = peer, .events = POLLIN};
    assert(shutdown(app, SHUT_WR) == 0);
    assert(poll(&pending, 1, 400) == 0);
    close(app);
    assert(poll(&pending, 1, 2000) > 0 && read(peer, &ch, 1) == 0);
    close(peer);
    ar_core_stop(core);
#endif
    close(server);
    core = ar_core_start("{\"version\":1,\"dns\":{\"fakeIpRange\":\"198.18.0.1/16\"},\"rules\":\"MATCH,REJECT\"}", NULL);
    assert(core);
    uint8_t q[] = {0,1,1,0,0,1,0,0,0,0,0,0,1,97,4,116,101,115,116,0,0,1,0,1};
    size_t n = ar_core_local_dns(core,q,sizeof(q),batch,sizeof(batch));
    assert(n > sizeof(q) && !memcmp(batch+n-4,(uint8_t[]){198,18,0,4},4));
    ar_core_clear_cache(core,true);
    assert(ar_core_open_tcp(core,"198.18.0.5",443,FLOW(AR_FLOW_DIRECT_RESTORE,"other")) == -1);
    ar_core_stop(core);
    return 0;
}
