/* test_net_policy.c: the offline network policy (FEXDARWIN_NET_POLICY=loopback-only): non-loopback connect and
 * send fail with EACCES, loopback works, the UDP allow list is honored, no default route is shown. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "test_fs_util.h"
#include "net.h"
#include "sig.h"
#include "../src/net/netpolicy.h"

static char ROOT[PATH_MAX];
static lkd_task *T;

static struct lx_sockaddr_in v4(const char *ip, uint16_t port)
{
    struct lx_sockaddr_in a = { .sin_family = LX_AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static void write_allow(char *path, size_t n)
{
    snprintf(path, n, "%s/allow.txt", ROOT);
    FILE *f = fopen(path, "w");
    fputs("# Valve relays\n\n198.51.100.7/32 27015-27050\n203.0.113.0/24 4380\n", f);
    fclose(f);
}

LT_TEST(connect_blocked)
{
    LT_EQ(lkd_net_policy_configure(1, NULL), 0);
    int s = (int)SC(T, socket, LX_AF_INET, LX_SOCK_STREAM, 0);
    struct lx_sockaddr_in a = v4("192.0.2.1", 443);
    LT_EQ(SC(T, connect, s, P(&a), sizeof a), -LX_EACCES);
    SC(T, close, s);
    int s6 = (int)SC(T, socket, LX_AF_INET6, LX_SOCK_STREAM, 0);
    struct lx_sockaddr_in6 b = { .sin6_family = LX_AF_INET6, .sin6_port = htons(443) };
    inet_pton(AF_INET6, "2001:db8::1", &b.sin6_addr);
    LT_EQ(SC(T, connect, s6, P(&b), sizeof b), -LX_EACCES);
    inet_pton(AF_INET6, "::ffff:192.0.2.1", &b.sin6_addr);
    LT_EQ(SC(T, connect, s6, P(&b), sizeof b), -LX_EACCES);
    SC(T, close, s6);
}

LT_TEST(loopback_works)
{
    LT_EQ(lkd_net_policy_configure(1, NULL), 0);
    int srv = (int)SC(T, socket, LX_AF_INET, LX_SOCK_STREAM, 0);
    struct lx_sockaddr_in a = v4("127.0.0.1", 0);
    LT_EQ(SC(T, bind, srv, P(&a), sizeof a), 0);
    LT_EQ(SC(T, listen, srv, 4), 0);
    int32_t l = sizeof a;
    LT_EQ(SC(T, getsockname, srv, P(&a), P(&l)), 0);
    int c = (int)SC(T, socket, LX_AF_INET, LX_SOCK_STREAM, 0);
    LT_EQ(SC(T, connect, c, P(&a), sizeof a), 0);
    int acc = (int)SC(T, accept, srv, 0, 0);
    LT_CHECK(acc >= 0);
    SC(T, close, acc); SC(T, close, c); SC(T, close, srv);
    /* a UDP datagram to loopback passes the check and is delivered */
    int u = (int)SC(T, socket, LX_AF_INET, LX_SOCK_DGRAM, 0);
    int r = (int)SC(T, socket, LX_AF_INET, LX_SOCK_DGRAM, 0);
    struct lx_sockaddr_in ra = v4("127.0.0.1", 0);
    LT_EQ(SC(T, bind, r, P(&ra), sizeof ra), 0);
    l = sizeof ra;
    LT_EQ(SC(T, getsockname, r, P(&ra), P(&l)), 0);
    LT_EQ(SC(T, sendto, u, P("x"), 1, 0, P(&ra), sizeof ra), 1);
    SC(T, close, u); SC(T, close, r);
}

LT_TEST(sends_blocked)
{
    LT_EQ(lkd_net_policy_configure(1, NULL), 0);
    int u = (int)SC(T, socket, LX_AF_INET, LX_SOCK_DGRAM, 0);
    struct lx_sockaddr_in a = v4("192.0.2.1", 53);
    LT_EQ(SC(T, sendto, u, P("x"), 1, 0, P(&a), sizeof a), -LX_EACCES);
    LT_EQ(SC(T, connect, u, P(&a), sizeof a), -LX_EACCES);
    struct iovec iov = { (void *)"x", 1 };
    struct lx_msghdr mh = { .msg_name = (uint64_t)(uintptr_t)&a, .msg_namelen = sizeof a,
                            .msg_iov = (uint64_t)(uintptr_t)&iov, .msg_iovlen = 1 };
    LT_EQ(SC(T, sendmsg, u, P(&mh), 0), -LX_EACCES);
    struct lx_mmsghdr mm = { .msg_hdr = mh };
    LT_EQ(SC(T, sendmmsg, u, P(&mm), 1, 0), -LX_EACCES);
    SC(T, close, u);
}

LT_TEST(udp_allow_list)
{
    char path[PATH_MAX];
    write_allow(path, sizeof path);
    LT_EQ(lkd_net_policy_configure(1, path), 0);
    struct lx_sockaddr_in ok = v4("198.51.100.7", 27030);
    struct lx_sockaddr_in net = v4("203.0.113.99", 4380);
    struct lx_sockaddr_in bad_port = v4("198.51.100.7", 27051);
    struct lx_sockaddr_in bad_ip = v4("198.51.100.8", 27030);
    LT_EQ(lkd_net_policy_check(LX_SOCK_DGRAM, (struct sockaddr *)&(struct sockaddr_in){ .sin_family = AF_INET,
          .sin_port = ok.sin_port, .sin_addr.s_addr = ok.sin_addr }), 0);
    LT_EQ(lkd_net_policy_check(LX_SOCK_DGRAM, (struct sockaddr *)&(struct sockaddr_in){ .sin_family = AF_INET,
          .sin_port = net.sin_port, .sin_addr.s_addr = net.sin_addr }), 0);
    LT_EQ(lkd_net_policy_check(LX_SOCK_DGRAM, (struct sockaddr *)&(struct sockaddr_in){ .sin_family = AF_INET,
          .sin_port = bad_port.sin_port, .sin_addr.s_addr = bad_port.sin_addr }), -LX_EACCES);
    LT_EQ(lkd_net_policy_check(LX_SOCK_DGRAM, (struct sockaddr *)&(struct sockaddr_in){ .sin_family = AF_INET,
          .sin_port = bad_ip.sin_port, .sin_addr.s_addr = bad_ip.sin_addr }), -LX_EACCES);
    /* TCP is never allowed out, even to a listed address */
    LT_EQ(lkd_net_policy_check(LX_SOCK_STREAM, (struct sockaddr *)&(struct sockaddr_in){ .sin_family = AF_INET,
          .sin_port = ok.sin_port, .sin_addr.s_addr = ok.sin_addr }), -LX_EACCES);
    int s = (int)SC(T, socket, LX_AF_INET, LX_SOCK_STREAM, 0);
    LT_EQ(SC(T, connect, s, P(&ok), sizeof ok), -LX_EACCES);
    SC(T, close, s);
}

LT_TEST(no_default_route)
{
    LT_EQ(lkd_net_policy_configure(1, NULL), 0);
    for (int v6 = 0; v6 < 2; v6++) {
        size_t n = 0;
        char *t = lkd_net_render_routes(v6, &n);
        LT_CHECK(t != NULL);
        if (!t) continue;
        /* Only default routes carry RTF_GATEWAY|RTF_UP (0003 / 00000003); prefix routes have 0001. */
        const char *pat = v6 ? " 00000003 " : "\t0003\t";
        LT_CHECK(strstr(t, pat) == NULL);
        free(t);
    }
}

LT_TEST(policy_off_unchanged)
{
    LT_EQ(lkd_net_policy_configure(0, NULL), 0);
    LT_EQ(lkd_net_policy_active(), 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(443) };
    inet_pton(AF_INET, "192.0.2.1", &a.sin_addr);
    LT_EQ(lkd_net_policy_check(LX_SOCK_STREAM, (struct sockaddr *)&a), 0);
}

int main(void)
{
    make_tmpdir(ROOT, sizeof ROOT, "netpolicy");
    lkd_config cfg = { .size = sizeof cfg, .guest_root = ROOT };
    if (lkd_init_config(&cfg) < 0 || fake_engine_init() < 0) { fprintf(stderr, "init failed\n"); return 2; }
    T = fs_task();
    lkd_sig_set_mask(T, LX_SIGBIT(LX_SIGPIPE));
    LT_RUN(connect_blocked);
    LT_RUN(loopback_works);
    LT_RUN(sends_blocked);
    LT_RUN(udp_allow_list);
    LT_RUN(no_default_route);
    LT_RUN(policy_off_unchanged);
    lkd_net_policy_configure(0, NULL);
    rm_rf(ROOT);
    return lt_finish();
}
