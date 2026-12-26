/*
 * metrics.c - Prometheus Metrics Endpoint
 *
 * Serves GET /metrics over TCP on the configured address, plus GET
 * /healthz for a liveness probe, GET /readyz for a readiness probe, a
 * read-only HTML dashboard at GET / and GET /dashboard, and JSON API
 * endpoints GET /api/status and GET /api/usage. One request per
 * connection with a short receive timeout and a bounded request buffer,
 * so a stuck or hostile client cannot park the thread.
 *
 * Nothing here changes state, but the body exposes client ids and traffic
 * counters, so 'metrics_token' can require 'Authorization: Bearer <token>'
 * on /metrics and the API. /healthz, /readyz and the static dashboard
 * shell are deliberately never authenticated: a probe or a browser should
 * not have to hold the secret to load the page, and the page asks for the
 * token before it fetches data.
 */

#include "metrics.h"
#include "logger.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)

/*
 * Windows has no endpoint: the tunnel is a client there, and the named
 * events in control.c already cover reload and statistics.
 */
int metrics_start(const pipesix_config_t *config, metrics_body_fn body,
                  metrics_ready_fn ready, metrics_api_fn api, void *arg)
{
    (void)config;
    (void)body;
    (void)ready;
    (void)api;
    (void)arg;
    return 0;
}

void metrics_stop(void)
{
}

int metrics_running(void)
{
    return 0;
}

#else

#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define METRICS_POLL_MS     500
#define METRICS_TIMEOUT_SEC 5
#define METRICS_BODY_MAX    65536u
#define METRICS_REQUEST_MAX 1024u

static int            s_listen_fd = -1;
static pthread_t      s_thread;
static atomic_int     s_stopping;
static int            s_started;
static metrics_body_fn s_body;
static metrics_ready_fn s_ready;
static metrics_api_fn  s_api;
static void           *s_body_arg;
static char           s_token[CONFIG_MAX_SECRET];

/*
 * Static dashboard shell. It holds no data and no secret: the page asks
 * for the token, keeps it in sessionStorage, and fetches /api/status and
 * /api/usage with an Authorization header. Text is written with
 * textContent so a client id or peer address cannot inject HTML.
 */
static const char s_dashboard_a[] =
    "<!doctype html>\n"
    "<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
    "<title>pipesix dashboard</title>\n"
    "<style>\n"
    "body{font-family:system-ui,-apple-system,sans-serif;margin:2rem;"
    "color:#1b1f24;background:#f6f8fa}\n"
    "h1{font-size:1.4rem;margin:0 0 1rem}p{margin:.4rem 0}\n"
    ".bar{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;"
    "margin-bottom:1rem}\n"
    "input{font:inherit;padding:.35rem .5rem;border:1px solid #b6c2cf;"
    "border-radius:4px}\n"
    "button{font:inherit;padding:.35rem .8rem;border:0;border-radius:4px;"
    "background:#0969da;color:#fff;cursor:pointer}\n"
    "table{border-collapse:collapse;width:100%;background:#fff;"
    "margin:.6rem 0 1.5rem;font-size:.9rem}\n"
    "th,td{text-align:left;padding:.45rem .6rem;"
    "border-bottom:1px solid #d0d7de}\n"
    "th{background:#eaeef2;font-weight:600}td.num,th.num{text-align:right;"
    "font-variant-numeric:tabular-nums}\n"
    ".err{color:#cf222e}.muted{color:#57606a}\n"
    "@media(prefers-color-scheme:dark){\n"
    "body{background:#0d1117;color:#e6edf3}table{background:#161b22}\n"
    "th{background:#1f2937}th,td{border-color:#30363d}\n"
    "input{background:#0d1117;color:#e6edf3;border-color:#30363d}}\n"
    "</style></head><body>\n"
    "<h1>pipesix</h1>\n"
    "<div class=\"bar\"><label>Token <input id=\"token\" type=\"password\" "
    "size=\"40\" autocomplete=\"off\"></label>"
    "<button id=\"load\">Load</button><span id=\"msg\" class=\"muted\"></span>"
    "</div>\n"
    "<div id=\"out\"><p class=\"muted\">Loading...</p></div>\n";

static const char s_dashboard_b[] =
    "<script>\n"
    "const $=(id)=>document.getElementById(id);\n"
    "$('token').value=sessionStorage.getItem('pipesix_token')||'';\n"
    "function fmtBytes(n){const u=['B','KiB','MiB','GiB','TiB'];"
    "let i=0,v=Number(n||0);while(v>=1024&&i<u.length-1){v/=1024;i++;}"
    "return v.toFixed(i?v<10?2:1:0)+' '+u[i];}\n"
    "function fmtUptime(s){s=Number(s||0);const d=Math.floor(s/86400);"
    "const h=Math.floor(s%86400/3600);const m=Math.floor(s%3600/60);"
    "return (d?d+'d ':'')+(h||d?h+'h ':'')+m+'m';}\n"
    "function table(cols,rows){const t=document.createElement('table');"
    "const tr=document.createElement('tr');"
    "for(const c of cols){const th=document.createElement('th');"
    "th.textContent=c[0];if(c[2])th.className='num';tr.appendChild(th);}"
    "t.appendChild(tr);"
    "for(const r of rows){const x=document.createElement('tr');"
    "for(const c of cols){const td=document.createElement('td');"
    "td.textContent=c[1](r);if(c[2])td.className='num';"
    "x.appendChild(td);}t.appendChild(x);}return t;}\n"
    "function heading(text){const h=document.createElement('h2');"
    "h.textContent=text;h.style.fontSize='1rem';return h;}\n"
    "function line(text,cls){const p=document.createElement('p');"
    "p.textContent=text;if(cls)p.className=cls;return p;}\n"
    "async function api(path){const h={};const tok=$('token').value.trim();"
    "if(tok)h['Authorization']='Bearer '+tok;"
    "const r=await fetch(path,{headers:h,cache:'no-store'});"
    "if(r.status===404)return null;if(r.status===401)"
    "throw new Error('Unauthorized: check the token');"
    "if(!r.ok)throw new Error('HTTP '+r.status);"
    "return await r.json();}\n"
    "function render(st,us){const out=$('out');out.textContent='';"
    "if(!st)return;"
    "const s=st.sessions||{},clients=s.clients||[];\n"
    "out.appendChild(line(st.mode+' '+(st.config||'')+'  -  up '+"
    "fmtUptime(st.uptime_seconds)+'  -  '+clients.length+'/'+"
    "(s.capacity||'?')+' sessions',null));\n"
    "if(clients.length){out.appendChild(heading('Sessions'));"
    "out.appendChild(table([['Client',(r)=>r.client_id],"
    "['Peer',(r)=>r.peer],['Version',(r)=>r.client_version||'-'],"
    "['State',(r)=>r.state],"
    "['Route',(r)=>r.route||'-'],"
    "['RX',(r)=>fmtBytes(r.rx_bytes),1],"
    "['TX',(r)=>fmtBytes(r.tx_bytes),1],"
    "['Frames',(r)=>r.frames,1],"
    "['Idle',(r)=>r.idle_seconds+'s',1]],clients));}\n"
    "const t=st.stats||{};out.appendChild(heading('Counters'));"
    "out.appendChild(line('rx '+fmtBytes(t.rx_bytes)+' in '+"
    "(t.rx_packets||0)+' packets, tx '+fmtBytes(t.tx_bytes)+' in '+"
    "(t.tx_packets||0)+' packets, dropped '+(t.dropped||0)+"
    "', policy denied '+(t.policy_denied||0)+', auth failures '+"
    "(t.auth_failures||0)+', handshakes '+(t.handshakes||0),'muted'));\n"
    "if(us&&us.clients){out.appendChild(heading('Usage ('+"
    "(us.period&&us.period.kind||'period')+')'));"
    "out.appendChild(table([['Client',(r)=>r.client_id],"
    "['Used',(r)=>fmtBytes(r.used_bytes),1],"
    "['Quota',(r)=>r.quota_bytes?fmtBytes(r.quota_bytes):'unlimited',1],"
    "['Left',(r)=>r.quota_bytes?fmtBytes(r.quota_remaining_bytes):'-',1],"
    "['Rate',(r)=>r.rate_kbps?r.rate_kbps+' kbit/s':'-',1],"
    "['Connected',(r)=>r.connected?'yes':'no'],"
    "['State',(r)=>r.state]],us.clients));}}\n"
    "async function refresh(){const msg=$('msg');msg.textContent='';"
    "msg.className='muted';"
    "sessionStorage.setItem('pipesix_token',$('token').value.trim());"
    "try{const st=await api('/api/status');"
    "const us=st?await api('/api/usage'):null;render(st,us);}"
    "catch(e){msg.textContent=e.message;msg.className='err';"
    "$('out').textContent='';}}\n"
    "$('load').addEventListener('click',refresh);"
    "$('token').addEventListener('keydown',(e)=>{if(e.key==='Enter')"
    "refresh();});\n"
    "refresh();setInterval(refresh,5000);\n"
    "</script></body></html>\n";

static void metrics_write_all(int fd, const char *buf, size_t len)
{
    size_t written = 0;

    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        if (n == 0) {
            return;
        }
        written += (size_t)n;
    }
}

static void metrics_respond_dashboard(int fd)
{
    char header[512];
    size_t len_a = strlen(s_dashboard_a);
    size_t len_b = strlen(s_dashboard_b);
    int header_len;

    header_len = snprintf(header, sizeof(header),
                          "HTTP/1.1 200 OK\r\n"
                          "Content-Type: text/html; charset=utf-8\r\n"
                          "Content-Length: %zu\r\n"
                          "Cache-Control: no-store\r\n"
                          "Connection: close\r\n"
                          "\r\n",
                          len_a + len_b);
    if (header_len < 0 || (size_t)header_len >= sizeof(header)) {
        return;
    }
    metrics_write_all(fd, header, (size_t)header_len);
    metrics_write_all(fd, s_dashboard_a, len_a);
    metrics_write_all(fd, s_dashboard_b, len_b);
}

static void metrics_respond(int fd, const char *status, const char *extra,
                            const char *content_type, const char *body)
{
    char header[640];
    int header_len;

    header_len = snprintf(header, sizeof(header),
                          "HTTP/1.1 %s\r\n"
                          "Content-Type: %s\r\n"
                          "Content-Length: %zu\r\n"
                          "%s"
                          "Cache-Control: no-store\r\n"
                          "Connection: close\r\n"
                          "\r\n",
                          status, content_type,
                          (body != NULL) ? strlen(body) : 0u,
                          (extra != NULL) ? extra : "");

    if (header_len < 0 || (size_t)header_len >= sizeof(header)) {
        return;
    }

    metrics_write_all(fd, header, (size_t)header_len);
    if (body != NULL) {
        metrics_write_all(fd, body, strlen(body));
    }
}

/*
 * Non-zero once the whole header block has arrived.
 */
static int head_complete(const char *request)
{
    return strstr(request, "\r\n\r\n") != NULL ||
           strstr(request, "\n\n") != NULL;
}

/*
 * Non-zero when c ends the request path (HTTP version, query or nothing).
 */
static int path_delimiter(char c)
{
    return c == ' ' || c == '?' || c == '\0';
}

/*
 * Return the length of the request path when it matches 'path' exactly
 * (up to a delimiter), or 0 when it does not.
 */
static size_t path_match(const char *request_line, const char *path)
{
    size_t len = strlen(path);

    if (strncmp(request_line, path, len) != 0) {
        return 0;
    }
    if (!path_delimiter(request_line[len])) {
        return 0;
    }
    return len;
}

/*
 * Compare a header name at the start of line, case-insensitively.
 * HTTP header names are not case-sensitive and nothing else here needs a
 * full header parser.
 */
static int header_name_matches(const char *line, const char *name)
{
    size_t i;

    for (i = 0; name[i] != '\0'; i++) {
        unsigned char got = (unsigned char)line[i];

        if (got == ':' || got == '\0') {
            return 0;
        }
        if (tolower((int)got) != tolower((int)(unsigned char)name[i])) {
            return 0;
        }
    }

    return line[i] == ':';
}

/*
 * Return the value of a header (after the colon and any spaces), or NULL.
 *
 * The value runs to the end of its line inside the request buffer, so a
 * caller must stop at the first CR, LF or NUL.
 */
static const char *find_header_value(const char *request, const char *name)
{
    const char *line = strchr(request, '\n');

    while (line != NULL) {
        line++;
        if (*line == '\r' || *line == '\n' || *line == '\0') {
            return NULL;   /* blank line: the header is not there */
        }

        if (header_name_matches(line, name)) {
            const char *value = line + strlen(name) + 1;

            while (*value == ' ' || *value == '\t') {
                value++;
            }
            return value;
        }

        line = strchr(line, '\n');
    }

    return NULL;
}

/*
 * Does the request carry 'Authorization: Bearer <token>'?
 *
 * The token bytes are compared without an early exit, so a caller cannot
 * learn the secret one prefix at a time from response timing. The length
 * of a wrong token is observable, which is true of every bearer check of
 * this shape and reveals nothing usable.
 */
static int authorized(const char *request, const char *token)
{
    const char *value = find_header_value(request, "authorization");
    size_t token_len;
    size_t i;
    unsigned char diff = 0;

    if (value == NULL || strlen(value) < 7) {
        return 0;
    }

    for (i = 0; i < 7; i++) {
        if (tolower((int)(unsigned char)value[i]) !=
            tolower((int)(unsigned char)"Bearer "[i])) {
            return 0;
        }
    }

    value += 7;
    token_len = strlen(token);

    for (i = 0; i < token_len; i++) {
        unsigned char got = (unsigned char)value[i];

        if (got == '\r' || got == '\n' || got == '\0') {
            return 0;
        }
        diff |= (unsigned char)(got ^ (unsigned char)token[i]);
    }

    if (value[i] != '\r' && value[i] != '\n' && value[i] != '\0') {
        return 0;   /* trailing junk: not this token */
    }

    return diff == 0;
}

/*
 * Read the request head, route it, and answer it.
 */
static void metrics_serve_connection(int fd)
{
    /* One server thread, so a static body buffer needs no locking. */
    static char body[METRICS_BODY_MAX];
    char request[METRICS_REQUEST_MAX];
    struct timeval timeout;
    size_t used = 0;
    ssize_t nread;
    const char *method;
    const char *path;
    int is_get;

    timeout.tv_sec = METRICS_TIMEOUT_SEC;
    timeout.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
               (socklen_t)sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
               (socklen_t)sizeof(timeout));

    /*
     * The whole header block is needed: the request line picks the route,
     * but the bearer token lives in a header.
     */
    while (used + 1 < sizeof(request)) {
        nread = read(fd, request + used, sizeof(request) - 1 - used);

        if (nread < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        if (nread == 0) {
            break;
        }

        used += (size_t)nread;
        request[used] = '\0';

        if (head_complete(request)) {
            break;
        }
    }

    request[used] = '\0';

    method = request;
    is_get = (strncmp(method, "GET ", 4) == 0) ? 1 : 0;

    if (!is_get) {
        metrics_respond(fd, "405 Method Not Allowed", NULL,
                        "text/plain; charset=utf-8", NULL);
        return;
    }

    path = method + 4;

    /*
     * Liveness only proves the process is running. Readiness is separate:
     * a relay with a closed TUN or socket is alive but cannot forward.
     * Neither probe requires the scrape token.
     */
    if (path_match(path, "/healthz") != 0) {
        metrics_respond(fd, "200 OK", NULL,
                        "text/plain; charset=utf-8", "ok\n");
        return;
    }

    if (path_match(path, "/readyz") != 0) {
        char reason[256] = "ready\n";
        int ready = 1;

        if (s_ready != NULL) {
            ready = s_ready(reason, sizeof(reason), s_body_arg);
        }
        metrics_respond(fd, ready ? "200 OK" : "503 Service Unavailable",
                        NULL, "text/plain; charset=utf-8", reason);
        return;
    }

    /*
     * The dashboard shell is static and public: it carries no data, and
     * the browser asks for the token before calling the API.
     */
    if (path_match(path, "/") != 0 || path_match(path, "/dashboard") != 0) {
        metrics_respond_dashboard(fd);
        return;
    }

    /*
     * Accept the path up to the query string or the HTTP version: "/metrics",
     * "/metrics?x=1" and "/metrics HTTP/1.1" all scrape, anything else is
     * a 404 so a wrong URL is obvious instead of an empty scrape.
     */
    if (path_match(path, "/metrics") == 0 &&
        path_match(path, "/api/status") == 0 &&
        path_match(path, "/api/usage") == 0) {
        metrics_respond(fd, "404 Not Found", NULL,
                        "text/plain; charset=utf-8", NULL);
        return;
    }

    if (s_token[0] != '\0' && !authorized(request, s_token)) {
        metrics_respond(fd, "401 Unauthorized",
                        "WWW-Authenticate: Bearer realm=\"pipesix\"\r\n",
                        "text/plain; charset=utf-8", NULL);
        return;
    }

    if (path_match(path, "/metrics") != 0) {
        body[0] = '\0';
        if (s_body == NULL ||
            s_body(body, sizeof(body), s_body_arg) != 0) {
            metrics_respond(fd, "500 Internal Server Error", NULL,
                            "text/plain; charset=utf-8", NULL);
            return;
        }
        metrics_respond(fd, "200 OK", NULL,
                        "text/plain; version=0.0.4; charset=utf-8", body);
        return;
    }

    /*
     * JSON API: /api/status and /api/usage. The role decides which paths
     * it supports; an unsupported path answers 404.
     */
    body[0] = '\0';
    {
        char name[32];
        size_t len = path_match(path, "/api/status");
        int rc;

        if (len == 0) {
            len = path_match(path, "/api/usage");
        }
        if (len == 0 || len >= sizeof(name)) {
            metrics_respond(fd, "404 Not Found", NULL,
                            "text/plain; charset=utf-8", NULL);
            return;
        }
        memcpy(name, path, len);
        name[len] = '\0';
        rc = (s_api != NULL)
                 ? s_api(name, body, sizeof(body), s_body_arg)
                 : -2;

        if (rc == -2) {
            metrics_respond(fd, "404 Not Found", NULL,
                            "text/plain; charset=utf-8", NULL);
        } else if (rc != 0) {
            metrics_respond(fd, "500 Internal Server Error", NULL,
                            "text/plain; charset=utf-8", NULL);
        } else {
            metrics_respond(fd, "200 OK", NULL,
                            "application/json; charset=utf-8", body);
        }
    }
}

static void *metrics_loop(void *arg)
{
    (void)arg;

    while (!atomic_load(&s_stopping)) {
        struct pollfd pfd;
        int ready;
        int fd;

        pfd.fd = s_listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        ready = poll(&pfd, 1, METRICS_POLL_MS);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (ready == 0) {
            continue;
        }

        fd = accept(s_listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (atomic_load(&s_stopping)) {
                break;
            }
            continue;
        }

        metrics_serve_connection(fd);
        close(fd);
    }

    return NULL;
}

int metrics_start(const pipesix_config_t *config, metrics_body_fn body,
                  metrics_ready_fn ready, metrics_api_fn api, void *arg)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *rp;
    char port[16];
    int gai;
    int fd = -1;

    if (config == NULL) {
        return -1;
    }

    /* No address means the operator did not ask for an endpoint. */
    if (config->metrics_address[0] == '\0') {
        if (config->metrics_token[0] != '\0') {
            log_warn("metrics_token is set but metrics_address is empty; "
                     "the metrics endpoint stays disabled");
        }
        return 0;
    }

    if (s_started) {
        return 0;
    }

    snprintf(port, sizeof(port), "%d", config->metrics_port);

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    gai = getaddrinfo(config->metrics_address, port, &hints, &result);
    if (gai != 0) {
        log_warn("Cannot resolve metrics_address '%s': %s",
                 config->metrics_address, gai_strerror(gai));
        return -1;
    }

    for (rp = result; rp != NULL; rp = rp->ai_next) {
        int optval = 1;

        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }

        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

        if (bind(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }

        close(fd);
        fd = -1;
    }

    freeaddrinfo(result);

    if (fd < 0) {
        log_warn("Cannot bind the metrics endpoint to %s:%d: %s",
                 config->metrics_address, config->metrics_port,
                 strerror(errno));
        return -1;
    }

    if (listen(fd, 8) != 0) {
        log_warn("Cannot listen on the metrics endpoint: %s",
                 strerror(errno));
        close(fd);
        return -1;
    }

    s_listen_fd = fd;
    s_body = body;
    s_ready = ready;
    s_api = api;
    s_body_arg = arg;
    snprintf(s_token, sizeof(s_token), "%s", config->metrics_token);
    atomic_store(&s_stopping, 0);

    if (pthread_create(&s_thread, NULL, metrics_loop, NULL) != 0) {
        log_warn("Cannot start the metrics thread: %s", strerror(errno));
        close(fd);
        s_listen_fd = -1;
        s_body = NULL;
        s_ready = NULL;
        s_api = NULL;
        s_body_arg = NULL;
        return -1;
    }

    s_started = 1;
    log_info("Metrics endpoint on http://%s:%d/metrics (dashboard at /) (%s)",
             config->metrics_address, config->metrics_port,
             s_token[0] != '\0' ? "bearer token required"
                                : "no authentication");
    return 0;
}

void metrics_stop(void)
{
    if (!s_started) {
        return;
    }

    atomic_store(&s_stopping, 1);
    pthread_join(s_thread, NULL);
    s_started = 0;

    if (s_listen_fd >= 0) {
        close(s_listen_fd);
        s_listen_fd = -1;
    }

    s_body = NULL;
    s_ready = NULL;
    s_api = NULL;
    s_body_arg = NULL;
    memset(s_token, 0, sizeof(s_token));
}

int metrics_running(void)
{
    return s_started;
}

#endif /* _WIN32 */
