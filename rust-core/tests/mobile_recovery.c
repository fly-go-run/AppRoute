#include "mobile_packets.h"
#include <errno.h>
static int fds(void) {
    int n = 0;
    for (int i = 0; i < 1024; i++)
        n += fcntl(i, F_GETFD) >= 0;
    return n;
}
static uint64_t start;
static uint64_t millis(void) {
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static long rss(void) {
#ifdef __APPLE__
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t n = MACH_TASK_BASIC_INFO_COUNT;
    assert(task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &n) == KERN_SUCCESS);
    return info.resident_size / 1024;
#else
    long pages;
    FILE *f = fopen("/proc/self/statm", "r");
    assert(f && fscanf(f, "%*d %ld", &pages) == 1);
    fclose(f);
    return pages * (sysconf(_SC_PAGESIZE) / 1024);
#endif
}
// reset_datagrams publishes an empty table before aborted workers finish closing sockets.
static int before_drain, drain_ms;
static int wait_for_release(int baseline) {
    uint64_t begin = millis();
    int count = before_drain = fds();
    while (count > baseline && millis() - begin < 1000) {
        usleep(5000);
        count = fds();
    }
    drain_ms = (int)(millis() - begin);
    if (count > baseline + 2)
        fprintf(stderr, "descriptor drain timed out: before=%d after=%d baseline=%d\n", before_drain, count,
                baseline);
    return count;
}
static void sample(const char *phase, int round, int fd, int total, int ok, int udp_ok, int first) {
    printf("LAB phase=%s ms=%llu round=%d fd=%d rss=%ld rejected=%d tcp=%d udp=%d dns=%d first_ms=%d "
           "before_drain=%d drain_ms=%d\n",
           phase, (unsigned long long)(millis() - start), round, fd, rss(), total, ok, udp_ok, udp_ok, first,
           before_drain, drain_ms);
}
static void net(int change) {
    char request[96];
    snprintf(request, sizeof(request), "{\"op\":\"network\",\"online\":%s,\"change\":%d}",
             change == 1 ? "false" : "true", change);
    char *s = ar_core_control(core, request);
    assert(s);
    ar_string_free(s);
}
static void refused(int src, int port) {
    inject(src, port, 2, 7, 0, NULL, 0);
    receive(6, src);
    assert((reply[33] & 0x17) == 0x12);
    uint32_t seq = ((uint32_t)get16(reply + 24) << 16) | get16(reply + 26);
    inject(src, port, 16, 8, seq + 1, NULL, 0);
    receive(6, src);
    assert((reply[33] & 5) == 4);
    // Client sends nothing after failure. No FIN, ACK or RST from the app.
}
static void empty_tcp(void) {
    wait_for("tunTcpCurrent", 0);
    wait_for("activeFlows", 0);
}
int main(int argc, char **argv) {
    int seconds = argc > 1 ? atoi(argv[1]) : 0, idle = argc > 2 ? atoi(argv[2]) : 0;
    assert(idle >= 0 && seconds >= idle && seconds <= 604800);
    int rapid = argc > 3 && atoi(argv[3]) == 1;
    stall_port = 8888;
    setbuf(stdout, NULL);
    alarm(seconds + 180);
    struct rlimit lim;
    assert(!getrlimit(RLIMIT_NOFILE, &lim));
    printf("initial_limit=%llu\n", (unsigned long long)lim.rlim_cur);
    lim.rlim_cur = 256;
    assert(!setrlimit(RLIMIT_NOFILE, &lim));
    listener = server(SOCK_STREAM, &tcp_port);
    assert(!listen(listener, 32));
    udp = server(SOCK_DGRAM, &udp_port);
    uint16_t dead;
    // Darwin can silently drop SYNs for bound but non-listening sockets.
    close(server(SOCK_STREAM, &dead));
    uint16_t slowport;
    int blackhole = server(SOCK_STREAM, &slowport);
    assert(!listen(blackhole, 64));
    char config[1024];
    snprintf(config, sizeof(config),
             "{\"version\":1,\"nodes\":[{\"name\":\"stall\",\"type\":\"http\",\"server\":\"127.0.0.1\","
             "\"port\":%u}],\"rules\":\"DST-PORT,8888,stall\\nMATCH,DIRECT\",\"dns\":{\"tunServers\":[\"198."
             "18.0.2\"],\"fakeIpRange\":\"198.18.0.1/16\"}}",
             slowport);
    core = ar_core_start(config, NULL);
    assert(core);
#ifdef __APPLE__
    tun = ar_tun_start(core, 4064, "", "", "", false);
#else
    assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pairfd));
    assert(!fcntl(pairfd[1], F_SETFL, O_NONBLOCK));
    tun = ar_tun_attach_fd(core, pairfd[1], 1500, "Android", "", false);
#endif
    assert(tun);
    refused(38000, dead);
    empty_tcp();
    dns_round(0);
    net(1);
    net(3);
    usleep(100000);
    const int base = fds();
    int max = base, total = 0, ok = 0, udp_ok = 0;
    printf("loopback TCP=%u UDP=%u\n", tcp_port, udp_port);
    start = millis();
    sample("start", 0, base, 0, 0, 0, 0);
    int r = 0;
    for (; r < 51 || millis() - start < (uint64_t)seconds * 1000; r++) {
        net(1);
        if (r % 13 == 12) {
            ar_core_tun_pressure(core, 2);
            wait_for("tunPressure", 2);
        }
        for (int i = 0; i < (r ? 52 : 2600); i++) {
            refused(39000 + total % 20000, dead);
            total++;
        }
        if (!r) {
            int held[48];
            for (int j = 0; j < 48; j++) {
                int src = 35000 + j;
                inject(src, 8888, 2, 7, 0, NULL, 0);
                receive(6, src);
                assert((reply[33] & 0x17) == 0x12);
                uint32_t seq = ((uint32_t)get16(reply + 24) << 16) | get16(reply + 26);
                inject(src, 8888, 16, 8, seq + 1, NULL, 0);
                ready(blackhole);
                held[j] = accept(blackhole, NULL, NULL);
                assert(held[j] >= 0);
                ready(held[j]);
                char hdr[7];
                assert(recv(held[j], hdr, sizeof(hdr), MSG_WAITALL) == 7 && !memcmp(hdr, "CONNECT", 7));
            }
            sample("stall", 1, fds(), total, ok, udp_ok, 0);
            sleep(12);
            unsigned long long resets = 0;
            for (int j = 0; j < 48; j++) {
                receive(6, 0);
                int idx = get16(reply + 22) - 35000;
                assert(idx >= 0 && idx < 48 && (reply[33] & 5) == 4);
                resets |= 1ULL << idx;
                close(held[j]);
            }
            assert(resets == ((1ULL << 48) - 1));
            empty_tcp();
            for (int i = 0; i < idle; i++) {
                if (i % 10 == 0)
                    sample("idle", 1, fds(), total, ok, udp_ok, 0);
                sleep(1);
            }
        }
        wait_for("tunTcpCurrent", 0);
        if (r % 13 == 12) {
            ar_core_tun_pressure(core, 0);
            wait_for("tunPressure", 0);
            assert(ar_core_apply(core, config, NULL) == 0);
        }
        uint64_t begin = millis();
        int first = 0;
        net((int[]){3, 0, 2}[r % 3]);
        wait_for("tunUdpCurrent", 0);
        empty_tcp();
        int settled = wait_for_release(base);
        assert(settled <= base + 2);
        if (settled > max)
            max = settled;
        for (int i = 0; i < 20; i++) {
            int idx = (20 * r + i) % WIDTH;
            connect_one(idx);
            tcp_round(idx, 0);
            if (!i)
                first = millis() - begin;
            inject(31000 + idx, tcp_port, 20, 8 + PAYLOAD, next_seq[idx], NULL, 0);
            // Wait until the injected RST reaches the server before closing it.
            ready(peers[idx]);
            char ch;
            int n = recv(peers[idx], &ch, 1, 0);
            assert(n == 0 || (n < 0 && errno == ECONNRESET));
            // The app already reset this flow. Reset the test peer too, so the
            // same loopback destination does not accumulate TIME_WAIT sockets.
            struct linger reset = {.l_onoff = 1, .l_linger = 0};
            assert(!setsockopt(peers[idx], SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)));
            close(peers[idx]);
            ok++;
        }
        empty_tcp();
        for (int i = 0; i < 20; i++) {
            udp_round(i, r);
            dns_round((20 * r + i) % 30000 + 1);
            udp_ok++;
        }
        // Measure descriptors after draining the previous round, before opening new UDP flows.
        sample("recovered", r + 1, settled, total, ok, udp_ok, first);
        if (!rapid && r >= 50 && millis() - start < (uint64_t)seconds * 1000)
            sleep(1);
    }
    net(1);
    net(3);
    wait_for("tunUdpCurrent", 0);
    empty_tcp();
    wait_for_release(base);
    assert(!getrlimit(RLIMIT_NOFILE, &lim));
    printf("end baseline=%d max_settled=%d final=%d soft=%llu\n", base, max, fds(),
           (unsigned long long)lim.rlim_cur);
    assert(fds() <= base + 1 && max <= base + 2 && lim.rlim_cur == 256);
    sample("end", r, fds(), total, ok, udp_ok, 0);
#ifdef __APPLE__
    ar_tun_cancel(tun);
    ar_tun_stop(tun);
#else
    assert(ar_tun_active(tun));
    ar_tun_detach(tun);
    close(pairfd[0]);
    close(pairfd[1]);
#endif
    ar_core_stop(core);
    close(listener);
    close(udp);
    close(blackhole);
    puts("PASS");
}
