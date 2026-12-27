/*
 * netconf.h - Client-side Route and DNS Automation
 *
 * Configures the host's IPv6 routing table and DNS resolver for the TUN
 * interface, and removes what it added on shutdown. The functions are
 * best-effort: the caller logs a warning when a host lacks the tools or
 * permissions, and the tunnel keeps working.
 */

#ifndef PIPESIX_NETCONF_H
#define PIPESIX_NETCONF_H

#include <stddef.h>

#define NETCONF_MAX_PREFIXES 16
#define NETCONF_MAX_DNS      8
#define NETCONF_PREFIX_LEN   64
#define NETCONF_ADDR_LEN     64

/*
 * Parse a comma or whitespace separated list of IPv6 prefixes. A bare
 * address is treated as /128. Each result is canonical "<addr>/<len>".
 *
 * Returns 0 on success, -1 on a malformed entry or when there are more
 * than 'max' entries. 'count' receives the number parsed (possibly zero
 * for an empty string).
 */
int netconf_parse_prefix_list(const char *text,
                              char out[][NETCONF_PREFIX_LEN], int max,
                              int *count);

/* Parse a comma or whitespace separated list of IPv6 addresses. */
int netconf_parse_dns_list(const char *text,
                           char out[][NETCONF_ADDR_LEN], int max,
                           int *count);

/*
 * Add or remove routes to 'ifname'. An empty prefix list means ::/0, so
 * 'route_auto = on' with no route_include sends the default route through
 * the tunnel.
 */
int netconf_routes_add(const char *ifname, const char *prefix_list);
int netconf_routes_del(const char *ifname, const char *prefix_list);

/*
 * Apply DNS servers to 'ifname' (Linux systemd-resolved/resolvconf,
 * Windows netsh; macOS has no portable hook and logs a warning), or
 * revert them.
 */
int netconf_dns_set(const char *ifname, const char *server_list);
int netconf_dns_clear(const char *ifname);

#endif /* PIPESIX_NETCONF_H */
