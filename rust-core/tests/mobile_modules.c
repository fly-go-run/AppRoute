// Exercise the production mobile ABI with no VPN, port, credentials or network.
#include "approute_rust.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void wait_for(ArCore *core, const char *expected) {
    for (int i = 0; i < 100; i++) {
        char *out = ar_core_control(core, "{\"op\":\"modulePanels\"}");
        assert(out);
        int ready = strstr(out, expected) != NULL;
        ar_string_free(out);
        if (ready) return;
        usleep(50000);
    }
    assert(0 && "module timed out");
}

int main(void) {
    const char *cfg = "{\"version\":1,\"rules\":\"MATCH,DIRECT\",\"httpModules\":[{\"jobs\":["
        "{\"name\":\"timer\",\"cron\":\"* * * * *\",\"script\":\"$persistentStore.write('mobile','key');$done({title:'ready'})\"},"
        "{\"name\":\"manual\",\"argument\":\"-ok\",\"script\":\"$done({content:$persistentStore.read('key')+$argument})\"}]}]}";
    ArCore *core = ar_core_start(cfg, NULL);
    assert(core);
    wait_for(core, "\"title\":\"ready\"");
    assert(ar_core_apply(core, cfg, NULL) == 0);
    char *out = ar_core_control(core, "{\"op\":\"modulePanels\",\"run\":1}");
    assert(out);
    ar_string_free(out);
    wait_for(core, "mobile-ok");
    assert(ar_core_apply(core, "{\"version\":1,\"rules\":\"MATCH,DIRECT\"}", NULL) == 0);
    wait_for(core, "[]");
    ar_core_stop(core);
    puts("PASS mobile modules: cron, script, storage, reload, manual panel, disable");
    return 0;
}
