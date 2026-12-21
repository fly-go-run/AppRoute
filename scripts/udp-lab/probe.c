// macOS UDP ancillary-data probe. Build with clang -Wall -Wextra -O2 probe.c -o probe.
#define __APPLE_USE_RFC_3542
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void fail(const char *what) {
    perror(what);
    exit(1);
}

static int socket_error(int fd) {
    int error = 0;
    socklen_t size = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size)) fail("SO_ERROR");
    return error;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: probe connected|unconnected port replies timeout_seconds ip [ip ...]\n");
        return 2;
    }
    const int connected = !strcmp(argv[1], "connected");
    const int count = atoi(argv[3]);
    struct timeval wait = {.tv_sec = atoi(argv[4])};
    if ((!connected && strcmp(argv[1], "unconnected")) || count < 1 || wait.tv_sec < 1 ||
        atoi(argv[2]) == 53 || atoi(argv[2]) < 1 || atoi(argv[2]) > 65535) return 2;
    setbuf(stdout, NULL);
    int fd = -1, family = AF_UNSPEC;
    for (int i = 5; i < argc; ++i) {
        struct addrinfo hints = {.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV, .ai_family = family, .ai_socktype = SOCK_DGRAM};
        struct addrinfo *peer = NULL;
        int e = getaddrinfo(argv[i], argv[2], &hints, &peer);
        if (e) { fprintf(stderr, "%s\n", gai_strerror(e)); return 2; }
        family = peer->ai_family;
        int v4 = family == AF_INET;
        if (fd < 0) {
            fd = socket(family, SOCK_DGRAM, 0);
            if (fd < 0) fail("socket");
            int on = 1;
            if (setsockopt(fd, v4 ? IPPROTO_IP : IPPROTO_IPV6, v4 ? IP_PKTINFO : IPV6_RECVPKTINFO, &on, sizeof(on))) fail("pktinfo");
            if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait))) fail("timeout");
        }
        if (connected && connect(fd, peer->ai_addr, peer->ai_addrlen)) fail("connect");
        unsigned char data[128], response[2048];
        arc4random_buf(data, sizeof(data));
        memcpy(data, "AR-UDP-1", 8);
        printf("pid=%d time=%ld mode=%s target=%s port=%s\n", getpid(), (long)time(NULL), argv[1], argv[i], argv[2]);
        ssize_t n = connected ? send(fd, data, sizeof(data), 0) : sendto(fd, data, sizeof(data), 0, peer->ai_addr, peer->ai_addrlen);
        if (n != sizeof(data)) fail("send");
        for (int j = 0; j < count; ++j) {
            struct sockaddr_storage from = {0};
            union { struct cmsghdr align; unsigned char bytes[512]; } control;
            struct iovec vec = {.iov_base = response, .iov_len = sizeof(response)};
            struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &vec, .msg_iovlen = 1,
                                 .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
            n = recvmsg(fd, &msg, 0);
            if (n < 0) {
                int err = errno;
                fprintf(stderr, "recvmsg errno=%d so_error=%d\n", err, socket_error(fd));
                return 1;
            }
            char host[NI_MAXHOST], port[NI_MAXSERV], addr[INET6_ADDRSTRLEN] = "-";
            if (getnameinfo((struct sockaddr *)&from, msg.msg_namelen, host, sizeof(host), port, sizeof(port),
                            NI_NUMERICHOST | NI_NUMERICSERV)) return 1;
            unsigned index = 0;
            int found = 0;
            for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                printf(" cmsg level=%d type=%d len=%u\n", c->cmsg_level, c->cmsg_type, c->cmsg_len);
                if (v4 && c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO && c->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
                    struct in_pktinfo info;
                    memcpy(&info, CMSG_DATA(c), sizeof(info));
                    index = info.ipi_ifindex;
                    inet_ntop(AF_INET, &info.ipi_addr, addr, sizeof(addr));
                    found = 1;
                } else if (!v4 && c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO && c->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
                    struct in6_pktinfo info;
                    memcpy(&info, CMSG_DATA(c), sizeof(info));
                    index = info.ipi6_ifindex;
                    inet_ntop(AF_INET6, &info.ipi6_addr, addr, sizeof(addr));
                    found = 1;
                }
            }
            int match = n == sizeof(data) && !memcmp(data, response, sizeof(data));
            printf(" time=%ld reply=%d from=%s port=%s bytes=%zd echo=%d pktinfo=%d dst=%s ifindex=%u ctrunc=%d so_error=%d\n",
                   (long)time(NULL), j, host, port, n, match, found, addr, index, !!(msg.msg_flags & MSG_CTRUNC), socket_error(fd));
            if (!match || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) return 1;
        }
        freeaddrinfo(peer);
    }
    close(fd);
    return 0;
}
