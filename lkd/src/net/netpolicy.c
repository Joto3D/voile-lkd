/* netpolicy.c: offline policy for the guest's network, the stand-in for a Linux network namespace with
 * 'ip route add prohibit default': a non-loopback destination fails at once with -EACCES, which Wine reports
 * as WSAEACCES (10013). Loopback, AF_UNIX and netlink are untouched.
 *
 * 0.0.0.0 and :: as a destination mean the local host on Linux (and on the macOS host), so they pass.
 * IPv4-mapped IPv6 destinations follow the IPv4 rules. TCP is never allowed out; UDP only to the allow list. */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "net_priv.h"
#include "netpolicy.h"

#define ALLOW_MAX 256

struct allow {
    uint32_t net, mask;     /* host order */
    uint16_t lo, hi;
};

static _Atomic int g_on;
static struct allow g_allow[ALLOW_MAX];
static int g_nallow;

int lkd_net_policy_active(void) { return atomic_load(&g_on); }

static int parse_line(char *s, struct allow *a)
{
    while (*s == ' ' || *s == '\t') s++;
    if (!*s || *s == '#' || *s == '\n') return 0;
    char ip[32];
    unsigned len = 32, lo, hi;
    int n;
    if (sscanf(s, "%31[0-9.]/%u %u-%u%n", ip, &len, &lo, &hi, &n) != 4) {
        if (sscanf(s, "%31[0-9.]/%u %u%n", ip, &len, &lo, &n) != 3) return -1;
        hi = lo;
    }
    struct in_addr ia;
    if (len > 32 || lo > 65535 || hi > 65535 || lo > hi || inet_pton(AF_INET, ip, &ia) != 1) return -1;
    a->mask = len ? 0xffffffffu << (32 - len) : 0;
    a->net = ntohl(ia.s_addr) & a->mask;
    a->lo = (uint16_t)lo;
    a->hi = (uint16_t)hi;
    return 1;
}

int lkd_net_policy_configure(int loopback_only, const char *allow_file)
{
    atomic_store(&g_on, 0);
    g_nallow = 0;
    if (!loopback_only) return 0;
    int rc = 0;
    if (allow_file && *allow_file) {
        FILE *f = fopen(allow_file, "r");
        if (!f) rc = -1;
        else {
            char line[256];
            while (fgets(line, sizeof line, f) && g_nallow < ALLOW_MAX) {
                int p = parse_line(line, &g_allow[g_nallow]);
                if (p > 0) g_nallow++;
                else if (p < 0) lkd_log("net: policy: ignoring bad allow line: %s", line);
            }
            fclose(f);
        }
    }
    atomic_store(&g_on, 1);
    lkd_log_once("net: offline policy active: loopback only, %d UDP allow entries", g_nallow);
    return rc;
}

static int v4_local(uint32_t a) { return (a >> 24) == 127 || a == 0; }

static int v4_allowed_udp(uint32_t a, uint16_t port)
{
    for (int i = 0; i < g_nallow; i++)
        if ((a & g_allow[i].mask) == g_allow[i].net && port >= g_allow[i].lo && port <= g_allow[i].hi) return 1;
    return 0;
}

int lkd_net_policy_check(int sock_type, const struct sockaddr *sa)
{
    if (!atomic_load(&g_on)) return 0;
    int udp = sock_type == LX_SOCK_DGRAM;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        uint32_t a = ntohl(in->sin_addr.s_addr);
        if (v4_local(a) || (udp && v4_allowed_udp(a, ntohs(in->sin_port)))) return 0;
        return -LX_EACCES;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
        const uint8_t *b = in6->sin6_addr.s6_addr;
        static const uint8_t z10[10];
        if (!memcmp(b, z10, 10) && b[10] == 0xff && b[11] == 0xff) {
            uint32_t a = (uint32_t)b[12] << 24 | (uint32_t)b[13] << 16 | (uint32_t)b[14] << 8 | b[15];
            if (v4_local(a) || (udp && v4_allowed_udp(a, ntohs(in6->sin6_port)))) return 0;
            return -LX_EACCES;
        }
        static const uint8_t z15[15];
        if (!memcmp(b, z15, 15) && (b[15] == 1 || b[15] == 0)) return 0;   /* ::1 and :: */
        return -LX_EACCES;
    }
    return 0;
}
