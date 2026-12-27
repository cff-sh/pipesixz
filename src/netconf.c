/*
 * netconf.c - Client-side Route and DNS Automation
 */

#include "netconf.h"
#include "logger.h"
#include "platform.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static void trim_token(char *s)
{
    char *start = s;
    char *end;

    while (*start != '\0' && isspace((unsigned char)*start)) {
        start++;
    }
    if (start != s) {
        memmove(s, start, strlen(start) + 1);
    }
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) {
        end--;
    }
    *end = '\0';
}

int netconf_parse_prefix_list(const char *text,
                              char out[][NETCONF_PREFIX_LEN], int max,
                              int *count)
{
    char work[512];
    char *p;

    if (count == NULL || max < 0) {
        return -1;
    }
    *count = 0;
    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    if (strlen(text) >= sizeof(work)) {
        return -1;
    }
    memcpy(work, text, strlen(text) + 1);

    p = work;
    while (*p != '\0') {
        char *token;
        char *slash;
        struct in6_addr addr;
        char formatted[INET6_ADDRSTRLEN];
        int prefix = 128;
        int n;

        while (*p != '\0' && (isspace((unsigned char)*p) || *p == ',')) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        token = p;
        while (*p != '\0' && !isspace((unsigned char)*p) && *p != ',') {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
        trim_token(token);
        if (token[0] == '\0') {
            continue;
        }
        if (*count >= max) {
            return -1;
        }

        slash = strchr(token, '/');
        if (slash != NULL) {
            char *endp = NULL;
            long value;

            *slash = '\0';
            if (slash[1] == '\0') {
                return -1;
            }
            errno = 0;
            value = strtol(slash + 1, &endp, 10);
            if (errno != 0 || endp == NULL || *endp != '\0' ||
                value < 0 || value > 128) {
                return -1;
            }
            prefix = (int)value;
        }
        if (inet_pton(AF_INET6, token, &addr) != 1) {
            return -1;
        }
        {
            unsigned int bit;

            for (bit = (unsigned int)prefix; bit < 128u; bit++) {
                addr.s6_addr[bit / 8u] &=
                    (uint8_t)(0xFFu << (8u - (bit % 8u)));
            }
        }
        if (inet_ntop(AF_INET6, &addr, formatted, sizeof(formatted)) == NULL) {
            return -1;
        }
        n = snprintf(out[*count], NETCONF_PREFIX_LEN, "%s/%d", formatted,
                     prefix);
        if (n < 0 || n >= NETCONF_PREFIX_LEN) {
            return -1;
        }
        (*count)++;
    }

    return 0;
}

int netconf_parse_dns_list(const char *text,
                           char out[][NETCONF_ADDR_LEN], int max, int *count)
{
    char work[512];
    char *p;

    if (count == NULL || max < 0) {
        return -1;
    }
    *count = 0;
    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    if (strlen(text) >= sizeof(work)) {
        return -1;
    }
    memcpy(work, text, strlen(text) + 1);

    p = work;
    while (*p != '\0') {
        char *token;
        struct in6_addr addr;
        char formatted[INET6_ADDRSTRLEN];
        int n;

        while (*p != '\0' && (isspace((unsigned char)*p) || *p == ',')) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        token = p;
        while (*p != '\0' && !isspace((unsigned char)*p) && *p != ',') {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
        trim_token(token);
        if (token[0] == '\0') {
            continue;
        }
        if (*count >= max) {
            return -1;
        }
        if (inet_pton(AF_INET6, token, &addr) != 1) {
            return -1;
        }
        if (inet_ntop(AF_INET6, &addr, formatted, sizeof(formatted)) == NULL) {
            return -1;
        }
        n = snprintf(out[*count], NETCONF_ADDR_LEN, "%s", formatted);
        if (n < 0 || n >= NETCONF_ADDR_LEN) {
            return -1;
        }
        (*count)++;
    }

    return 0;
}

#if defined(_WIN32)

#define NETCONF_MAX_ADAPTER_NAME 127

static int valid_adapter_name(const char *name)
{
    size_t i;
    size_t len;

    if (name == NULL) {
        return 0;
    }
    len = strlen(name);
    if (len == 0 || len > NETCONF_MAX_ADAPTER_NAME) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];

        if (c < 0x20 || c == 0x7F || c == '"' || c == '\\') {
            return 0;
        }
    }
    return 1;
}

static size_t append_argument(WCHAR *line, size_t used, size_t capacity,
                              const WCHAR *arg)
{
    size_t need = used;

    if (need + 4 > capacity) {
        return 0;
    }
    line[need++] = L' ';
    line[need++] = L'"';
    while (*arg != L'\0') {
        if (need + 4 > capacity) {
            return 0;
        }
        if (*arg == L'"') {
            line[need++] = L'\\';
        }
        line[need++] = *arg++;
    }
    line[need++] = L'"';
    line[need] = L'\0';
    return need;
}

static int run_netsh(const char *const *args, size_t count)
{
    WCHAR line[1024];
    WCHAR wide[256];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD status = 0;
    size_t used;
    size_t i;

    memcpy(line, L"netsh.exe", sizeof(L"netsh.exe"));
    used = wcslen(line);
    for (i = 0; i < count; i++) {
        if (psix_utf8_to_wide(args[i], wide,
                              sizeof(wide) / sizeof(wide[0])) != 0) {
            return -1;
        }
        used = append_argument(line, used, sizeof(line) / sizeof(line[0]),
                               wide);
        if (used == 0) {
            return -1;
        }
    }

    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(L"netsh.exe", line, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return -1;
    }
    (void)WaitForSingleObject(pi.hProcess, INFINITE);
    (void)GetExitCodeProcess(pi.hProcess, &status);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)status;
}

int netconf_routes_add(const char *ifname, const char *prefix_list)
{
    char prefixes[NETCONF_MAX_PREFIXES][NETCONF_PREFIX_LEN];
    int count = 0;
    int i;

    if (!valid_adapter_name(ifname)) {
        return -1;
    }
    if (prefix_list == NULL || prefix_list[0] == '\0') {
        prefix_list = "::/0";
    }
    if (netconf_parse_prefix_list(prefix_list, prefixes, NETCONF_MAX_PREFIXES,
                                  &count) != 0 || count == 0) {
        return -1;
    }

    for (i = 0; i < count; i++) {
        char prefix_arg[NETCONF_PREFIX_LEN + 16];
        char name_arg[160];
        const char *args[8];

        snprintf(prefix_arg, sizeof(prefix_arg), "prefix=%.*s",
                 NETCONF_PREFIX_LEN - 1, prefixes[i]);
        snprintf(name_arg, sizeof(name_arg), "interface=%.*s",
                 NETCONF_MAX_ADAPTER_NAME, ifname);
        args[0] = "interface";
        args[1] = "ipv6";
        args[2] = "add";
        args[3] = "route";
        args[4] = prefix_arg;
        args[5] = name_arg;
        args[6] = "store=active";
        args[7] = NULL;
        if (run_netsh(args, 7) != 0) {
            log_warn("netsh could not add route %s on '%s'", prefixes[i],
                     ifname);
            return -1;
        }
    }
    return 0;
}

int netconf_routes_del(const char *ifname, const char *prefix_list)
{
    char prefixes[NETCONF_MAX_PREFIXES][NETCONF_PREFIX_LEN];
    int count = 0;
    int i;

    if (!valid_adapter_name(ifname)) {
        return -1;
    }
    if (prefix_list == NULL || prefix_list[0] == '\0') {
        prefix_list = "::/0";
    }
    if (netconf_parse_prefix_list(prefix_list, prefixes, NETCONF_MAX_PREFIXES,
                                  &count) != 0 || count == 0) {
        return -1;
    }

    for (i = 0; i < count; i++) {
        char prefix_arg[NETCONF_PREFIX_LEN + 16];
        char name_arg[160];
        const char *args[6];

        snprintf(prefix_arg, sizeof(prefix_arg), "prefix=%.*s",
                 NETCONF_PREFIX_LEN - 1, prefixes[i]);
        snprintf(name_arg, sizeof(name_arg), "interface=%.*s",
                 NETCONF_MAX_ADAPTER_NAME, ifname);
        args[0] = "interface";
        args[1] = "ipv6";
        args[2] = "delete";
        args[3] = "route";
        args[4] = prefix_arg;
        args[5] = name_arg;
        if (run_netsh(args, 6) != 0) {
            log_debug("netsh could not remove route %s on '%s'", prefixes[i],
                      ifname);
        }
    }
    return 0;
}

int netconf_dns_set(const char *ifname, const char *server_list)
{
    char servers[NETCONF_MAX_DNS][NETCONF_ADDR_LEN];
    int count = 0;
    int i;

    if (!valid_adapter_name(ifname)) {
        return -1;
    }
    if (netconf_parse_dns_list(server_list, servers, NETCONF_MAX_DNS,
                               &count) != 0 || count == 0) {
        return -1;
    }
    {
        char name_arg[160];
        const char *args[8];

        snprintf(name_arg, sizeof(name_arg), "name=%.*s",
                 NETCONF_MAX_ADAPTER_NAME, ifname);
        args[0] = "interface";
        args[1] = "ipv6";
        args[2] = "set";
        args[3] = "dnsservers";
        args[4] = name_arg;
        args[5] = "static";
        args[6] = servers[0];
        args[7] = "primary";
        if (run_netsh(args, 8) != 0) {
            log_warn("netsh could not set DNS on '%s'", ifname);
            return -1;
        }
    }
    for (i = 1; i < count; i++) {
        char name_arg[160];
        char index_arg[32];
        const char *args[8];

        snprintf(name_arg, sizeof(name_arg), "name=%.*s",
                 NETCONF_MAX_ADAPTER_NAME, ifname);
        snprintf(index_arg, sizeof(index_arg), "index=%d", i + 1);
        args[0] = "interface";
        args[1] = "ipv6";
        args[2] = "add";
        args[3] = "dnsservers";
        args[4] = name_arg;
        args[5] = servers[i];
        args[6] = index_arg;
        args[7] = "validate=no";
        if (run_netsh(args, 8) != 0) {
            log_warn("netsh could not add DNS %s on '%s'", servers[i], ifname);
        }
    }
    return 0;
}

int netconf_dns_clear(const char *ifname)
{
    char name_arg[160];
    const char *args[7];

    if (!valid_adapter_name(ifname)) {
        return -1;
    }
    snprintf(name_arg, sizeof(name_arg), "name=%.*s",
             NETCONF_MAX_ADAPTER_NAME, ifname);
    args[0] = "interface";
    args[1] = "ipv6";
    args[2] = "set";
    args[3] = "dnsservers";
    args[4] = name_arg;
    args[5] = "source=dhcp";
    args[6] = NULL;
    return run_netsh(args, 6) == 0 ? 0 : -1;
}

#else /* POSIX */

static int run_command(char *const argv[], const char *input, int quiet)
{
    pid_t pid;
    int status;
    int pipefd[2] = { -1, -1 };
    size_t input_len = (input != NULL) ? strlen(input) : 0u;

    if (input_len > 0 && pipe(pipefd) != 0) {
        return -1;
    }

    pid = fork();
    if (pid < 0) {
        if (pipefd[0] >= 0) {
            close(pipefd[0]);
            close(pipefd[1]);
        }
        return -1;
    }
    if (pid == 0) {
        if (input_len > 0) {
            close(pipefd[1]);
            if (dup2(pipefd[0], STDIN_FILENO) < 0) {
                _exit(126);
            }
            if (pipefd[0] > STDERR_FILENO) {
                close(pipefd[0]);
            }
        }
        if (quiet) {
            int null_fd = open("/dev/null", O_WRONLY);

            if (null_fd >= 0) {
                (void)dup2(null_fd, STDOUT_FILENO);
                (void)dup2(null_fd, STDERR_FILENO);
                if (null_fd > STDERR_FILENO) {
                    close(null_fd);
                }
            }
        } else {
            int null_fd = open("/dev/null", O_RDONLY);

            if (null_fd >= 0) {
                (void)dup2(null_fd, STDIN_FILENO);
                if (null_fd > STDERR_FILENO) {
                    close(null_fd);
                }
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    if (input_len > 0) {
        struct sigaction ignore;
        struct sigaction previous;
        size_t written = 0;

        /*
         * A helper that fails early (for example resolvectl or resolvconf
         * not installed) closes its stdin while we are still writing.
         * Ignore SIGPIPE so an unavailable tool degrades to a warning
         * instead of terminating the tunnel.
         */
        memset(&ignore, 0, sizeof(ignore));
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        (void)sigaction(SIGPIPE, &ignore, &previous);

        close(pipefd[0]);
        while (written < input_len) {
            ssize_t n = write(pipefd[1], input + written,
                              input_len - written);

            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            written += (size_t)n;
        }
        close(pipefd[1]);
        (void)sigaction(SIGPIPE, &previous, NULL);
    }

    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -1;
}

int netconf_routes_add(const char *ifname, const char *prefix_list)
{
    char prefixes[NETCONF_MAX_PREFIXES][NETCONF_PREFIX_LEN];
    int count = 0;
    int i;
    int failures = 0;

    if (ifname == NULL || ifname[0] == '\0') {
        return -1;
    }
    if (prefix_list == NULL || prefix_list[0] == '\0') {
        prefix_list = "::/0";
    }
    if (netconf_parse_prefix_list(prefix_list, prefixes, NETCONF_MAX_PREFIXES,
                                  &count) != 0 || count == 0) {
        return -1;
    }

    for (i = 0; i < count; i++) {
#if defined(__linux__)
        char *argv[] = { "ip", "-6", "route", "replace", prefixes[i],
                         "dev", (char *)ifname, NULL };

        if (run_command(argv, NULL, 1) != 0) {
            log_warn("Could not add route %s on %s", prefixes[i], ifname);
            failures++;
        }
#elif defined(__APPLE__)
        char *argv_add[] = { "route", "add", "-inet6", prefixes[i],
                             "-interface", (char *)ifname, NULL };
        char *argv_change[] = { "route", "change", "-inet6", prefixes[i],
                                "-interface", (char *)ifname, NULL };
        int rc = run_command(argv_add, NULL, 1);

        if (rc != 0) {
            rc = run_command(argv_change, NULL, 1);
        }
        if (rc != 0) {
            log_warn("Could not add route %s on %s", prefixes[i], ifname);
            failures++;
        }
#else
        log_warn("Automatic routes are not supported on this platform");
        return -1;
#endif
    }
    return failures == 0 ? 0 : -1;
}

int netconf_routes_del(const char *ifname, const char *prefix_list)
{
    char prefixes[NETCONF_MAX_PREFIXES][NETCONF_PREFIX_LEN];
    int count = 0;
    int i;

    if (ifname == NULL || ifname[0] == '\0') {
        return -1;
    }
    if (prefix_list == NULL || prefix_list[0] == '\0') {
        prefix_list = "::/0";
    }
    if (netconf_parse_prefix_list(prefix_list, prefixes, NETCONF_MAX_PREFIXES,
                                  &count) != 0 || count == 0) {
        return -1;
    }

    for (i = 0; i < count; i++) {
#if defined(__linux__)
        char *argv[] = { "ip", "-6", "route", "del", prefixes[i],
                         "dev", (char *)ifname, NULL };

        (void)run_command(argv, NULL, 1);
#elif defined(__APPLE__)
        char *argv[] = { "route", "delete", "-inet6", prefixes[i], NULL };

        (void)run_command(argv, NULL, 1);
#else
        (void)i;
        return -1;
#endif
    }
    return 0;
}

int netconf_dns_set(const char *ifname, const char *server_list)
{
    char servers[NETCONF_MAX_DNS][NETCONF_ADDR_LEN];
    int count = 0;
    int i;

    if (ifname == NULL || ifname[0] == '\0') {
        return -1;
    }
    if (netconf_parse_dns_list(server_list, servers, NETCONF_MAX_DNS,
                               &count) != 0 || count == 0) {
        return -1;
    }

#if defined(__linux__)
    {
        char *argv[NETCONF_MAX_DNS + 4];
        int rc;

        argv[0] = "resolvectl";
        argv[1] = "dns";
        argv[2] = (char *)ifname;
        for (i = 0; i < count; i++) {
            argv[3 + i] = servers[i];
        }
        argv[3 + count] = NULL;
        rc = run_command(argv, NULL, 1);
        if (rc == 0) {
            char *domain_argv[] = { "resolvectl", "domain",
                                    (char *)ifname, "~.", NULL };

            if (run_command(domain_argv, NULL, 1) == 0) {
                log_info("Configured DNS on %s via resolvectl", ifname);
                return 0;
            }
        }
    }

    {
        char input[512];
        size_t used = 0;
        char name[256];

        if (snprintf(name, sizeof(name), "%s.pipesix", ifname) >=
            (int)sizeof(name)) {
            return -1;
        }
        for (i = 0; i < count; i++) {
            int n = snprintf(input + used, sizeof(input) - used,
                             "nameserver %s\n", servers[i]);

            if (n < 0 || (size_t)n >= sizeof(input) - used) {
                return -1;
            }
            used += (size_t)n;
        }
        {
            char *argv[] = { "resolvconf", "-a", name, NULL };

            if (run_command(argv, input, 1) == 0) {
                log_info("Configured DNS on %s via resolvconf", ifname);
                return 0;
            }
        }
    }
    log_warn("Could not configure DNS on %s (need resolvectl or resolvconf)",
             ifname);
    return -1;
#elif defined(__APPLE__)
    (void)servers;
    (void)count;
    (void)i;
    log_warn("Automatic DNS setup is not supported on macOS; configure the "
             "resolver for %s manually", ifname);
    return -1;
#else
    (void)servers;
    (void)count;
    (void)i;
    return -1;
#endif
}

int netconf_dns_clear(const char *ifname)
{
    if (ifname == NULL || ifname[0] == '\0') {
        return -1;
    }
#if defined(__linux__)
    {
        char *revert_argv[] = { "resolvectl", "revert", (char *)ifname,
                                NULL };
        char name[256];
        char *del_argv[4];

        if (run_command(revert_argv, NULL, 1) == 0) {
            return 0;
        }
        if (snprintf(name, sizeof(name), "%s.pipesix", ifname) >=
            (int)sizeof(name)) {
            return -1;
        }
        del_argv[0] = "resolvconf";
        del_argv[1] = "-d";
        del_argv[2] = name;
        del_argv[3] = NULL;
        return run_command(del_argv, NULL, 1) == 0 ? 0 : -1;
    }
#elif defined(__APPLE__)
    return 0;
#else
    return -1;
#endif
}

#endif /* _WIN32 */
