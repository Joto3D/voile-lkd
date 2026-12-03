/* netpolicy.h: the offline network policy (FEXDARWIN_NET_POLICY=loopback-only). Internal to the net module. */
#ifndef LKD_NETPOLICY_H
#define LKD_NETPOLICY_H

#include <sys/socket.h>

/* Set once by the engine at start, before the first guest process; host memory, so every host fork() child
 * (every guest process) inherits it and the guest cannot clear it. loopback_only 0 turns the policy off.
 * allow_file: host path of "a.b.c.d/len lo-hi" lines, UDP over IPv4 only; unreadable means an empty list.
 * Returns 0, or -1 with errno when the allow file cannot be read (the policy is then on with no entries). */
int lkd_net_policy_configure(int loopback_only, const char *allow_file);

/* 1 when the policy is on. */
int lkd_net_policy_active(void);

/* Destination check for connect and for each datagram of an unconnected send, on a host sockaddr of an
 * AF_INET/AF_INET6 socket of Linux type sock_type. 0, or -LX_EACCES (what Wine maps to WSAEACCES). */
int lkd_net_policy_check(int sock_type, const struct sockaddr *sa);

#endif
