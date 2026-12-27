/* netdns [-d ADDR]... CMD...: run CMD with DNS sent to port 53 of localhost (or of
 * the ADDRs given instead) answered by Android's netd, so it follows the system's Private DNS setting.
 * No root needed. aarch64 only.
 *
 * - A seccomp filter stops CMD (and its children) only on connect/sendto/sendmsg/
 *   sendmmsg; if the target is port 53 of a chosen address, it is changed to ours.
 * - Threads in this process listen on that port and pass raw queries to netd.
 * - Syscalls Android blocks with SIGSYS fail softly instead of killing CMD.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <getopt.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __aarch64__
#error "aarch64 only"
#endif

#define MAXMSG 65535
static uint16_t port_be;             /* our DNS port, network order */
static int udp4, udp6 = -1, tcp4, tcp6 = -1;
static volatile pid_t child;

static void die(const char *m) { fprintf(stderr, "netdns: %s: %s\n", m, strerror(errno)); exit(125); }

/* ---------- which DNS servers to redirect ---------- */

static char **pats;                  /* addresses or globs */
static size_t npats;

static void add_pat(const char *p, const char *from) {
    char b[INET6_ADDRSTRLEN]; uint8_t raw[16];
    if (!strcmp(p, "localhost")) { add_pat("127.*", from); p = "::1"; }
    if (inet_pton(AF_INET6, p, raw) == 1) p = inet_ntop(AF_INET6, raw, b, sizeof b);  /* usual spelling */
    else if (inet_pton(AF_INET, p, raw) != 1 &&
             (!strpbrk(p, "*?[") || p[strspn(p, "0123456789abcdefABCDEF.:*?[]!-")])) {
        fprintf(stderr, "netdns: %s: '%s' is not an IP address, glob or 'localhost'\n", from, p);
        exit(125);
    }
    pats = realloc(pats, (npats + 1) * sizeof *pats);
    if (!pats || !(pats[npats++] = strdup(p))) die("memory");
}
/* Separated by spaces or commas; # starts a comment */
static void add_pats(char *l, const char *from) {
    char *save;
    l[strcspn(l, "#")] = 0;
    for (char *p = strtok_r(l, " \t\r\n,", &save); p; p = strtok_r(NULL, " \t\r\n,", &save)) add_pat(p, from);
}
static void read_config(const char *path) {
    char def[4096], *l = NULL; size_t cap = 0;
    const char *x = getenv("XDG_CONFIG_HOME"), *h = getenv("HOME"), *f = path;
    if (!f) {
        if (x && *x) snprintf(def, sizeof def, "%s/netdns.conf", x);
        else if (h && *h) snprintf(def, sizeof def, "%s/.config/netdns.conf", h);
        else return;
        f = def;
    }
    FILE *fp = fopen(f, "re");
    if (!fp) { if (!path && errno == ENOENT) return; die(f); }
    while (getline(&l, &cap, fp) >= 0) add_pats(l, f);
    free(l); fclose(fp);
}
static int wanted(int fam, const void *addr) {
    char b[INET6_ADDRSTRLEN];
    if (!inet_ntop(fam, addr, b, sizeof b)) return 0;
    for (size_t i = 0; i < npats; i++) if (!fnmatch(pats[i], b, FNM_CASEFOLD)) return 1;
    return 0;
}

/* ---------- DNS: forward raw messages to netd ---------- */

static int rdall(int fd, void *p, size_t n) {
    char *c = p;
    while (n) {
        ssize_t r = read(fd, c, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        c += r; n -= r;
    }
    return 0;
}
static int wrall(int fd, const void *p, size_t n) {
    const char *c = p;
    while (n) {
        ssize_t r = send(fd, c, n, MSG_NOSIGNAL);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        c += r; n -= r;
    }
    return 0;
}
static void timeouts(int fd, int s) {
    struct timeval tv = { s, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

/* netd protocol: "resnsend <netid> <flags> <base64>\0" -> be32 rcode (<0: error), be32 len, answer */
static int netd_query(const uint8_t *q, size_t n, uint8_t *ans) {
    static const char b[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), ret = -1;
    if (fd < 0) return -1;
    char *req = malloc(n * 4 / 3 + 64);
    if (!req) goto out;
    size_t o = sprintf(req, "resnsend 0 0 ");
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = q[i] << 16 | (i + 1 < n ? q[i+1] << 8 : 0) | (i + 2 < n ? q[i+2] : 0);
        req[o++] = b[v >> 18]; req[o++] = b[v >> 12 & 63];
        req[o++] = i + 1 < n ? b[v >> 6 & 63] : '=';
        req[o++] = i + 2 < n ? b[v & 63] : '=';
    }
    req[o++] = 0;
    timeouts(fd, 30);
    struct sockaddr_un sa = { .sun_family = AF_UNIX, .sun_path = "/dev/socket/dnsproxyd" };
    uint32_t h;
    if (connect(fd, (void *)&sa, sizeof sa) || wrall(fd, req, o)) goto out;
    if (rdall(fd, &h, 4) || (int32_t)ntohl(h) < 0) goto out;
    if (rdall(fd, &h, 4) || (h = ntohl(h)) < 12 || h > MAXMSG || rdall(fd, ans, h)) goto out;
    memcpy(ans, q, 2);
    ret = h;
out:
    free(req); close(fd);
    return ret;
}

/* End of the first question, or 0 if malformed */
static size_t qend(const uint8_t *m, size_t n) {
    size_t p = 12;
    while (p < n && m[p]) { if (m[p] > 63) return 0; p += m[p] + 1; }
    return p + 5 <= n ? p + 5 : 0;
}
static int answer(const uint8_t *q, size_t n, uint8_t *ans) {
    int r = netd_query(q, n, ans);
    if (r > 0) return r;
    size_t e = qend(q, n);           /* SERVFAIL */
    if (!e) e = 12;
    memcpy(ans, q, e);
    ans[2] = 0x80 | (q[2] & 0x79); ans[3] = 0x82;
    memset(ans + 4, 0, 8);
    if (e > 12) ans[5] = 1;
    return e;
}
static size_t udp_limit(const uint8_t *q, size_t n) {
    size_t e = qend(q, n);           /* OPT directly after the question */
    if (e && e + 11 <= n && !q[e] && !q[e+1] && q[e+2] == 41) {
        size_t s = q[e+3] << 8 | q[e+4];
        return s < 512 ? 512 : s;
    }
    return 512;
}

struct job { int fd; socklen_t al; struct sockaddr_storage a; size_t n; uint8_t q[]; };

static void *udp_job(void *p) {
    struct job *j = p;
    uint8_t *ans = malloc(MAXMSG);
    if (ans) {
        size_t r = answer(j->q, j->n, ans);
        if (r > udp_limit(j->q, j->n)) {      /* truncated: client retries over TCP */
            size_t e = qend(ans, r);
            if (!e) e = 12;
            ans[2] |= 2; memset(ans + 6, 0, 6);
            if (e == 12) ans[4] = ans[5] = 0;
            r = e;
        }
        sendto(j->fd, ans, r, MSG_NOSIGNAL, (void *)&j->a, j->al);
    }
    free(ans); free(j);
    return NULL;
}
static void *tcp_job(void *p) {
    int fd = (int)(intptr_t)p;
    uint8_t *q = malloc(MAXMSG), *ans = malloc(MAXMSG + 2), l[2];
    timeouts(fd, 30);
    while (q && ans && !rdall(fd, l, 2)) {
        size_t n = l[0] << 8 | l[1];
        if (n < 12 || rdall(fd, q, n)) break;
        size_t r = answer(q, n, ans + 2);
        ans[0] = r >> 8; ans[1] = r;
        if (wrall(fd, ans, r + 2)) break;
    }
    free(q); free(ans); close(fd);
    return NULL;
}
static void spawn(void *(*f)(void *), void *arg, void (*fail)(void *)) {
    pthread_t t;
    if (pthread_create(&t, NULL, f, arg)) fail(arg); else pthread_detach(t);
}
static void closefd(void *p) { close((int)(intptr_t)p); }

static void *dns_loop(void *u) {
    (void)u;
    struct pollfd p[4] = { {udp4, POLLIN, 0}, {udp6, POLLIN, 0}, {tcp4, POLLIN, 0}, {tcp6, POLLIN, 0} };
    static uint8_t buf[MAXMSG];
    for (;;) {
        if (poll(p, 4, -1) < 0) continue;
        for (int i = 0; i < 4; i++) {
            if (!(p[i].revents & POLLIN)) continue;
            if (i >= 2) {
                int c = accept4(p[i].fd, NULL, NULL, SOCK_CLOEXEC);
                if (c >= 0) spawn(tcp_job, (void *)(intptr_t)c, closefd);
                continue;
            }
            struct sockaddr_storage a; socklen_t al = sizeof a;
            ssize_t n = recvfrom(p[i].fd, buf, sizeof buf, MSG_DONTWAIT, (void *)&a, &al);
            if (n < 12) continue;
            struct job *j = malloc(sizeof *j + n);
            if (!j) continue;
            j->fd = p[i].fd; j->al = al; j->a = a; j->n = n;
            memcpy(j->q, buf, n);
            spawn(udp_job, j, free);
        }
    }
}

static int lsock(int fam, int type, uint16_t port) {
    int fd = socket(fam, type | SOCK_CLOEXEC, 0), one = 1;
    if (fd < 0) return -1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = port, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 b = { .sin6_family = AF_INET6, .sin6_port = port, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    if (fam == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    if (bind(fd, fam == AF_INET ? (void *)&a : (void *)&b, fam == AF_INET ? sizeof a : sizeof b) ||
        (type == SOCK_STREAM && listen(fd, 64))) { close(fd); return -1; }
    return fd;
}
/* One free port for UDP and TCP, on 127.0.0.1 and (if available) ::1 */
static void open_socks(void) {
    for (int i = 0; i < 50; i++) {
        struct sockaddr_in a; socklen_t l = sizeof a;
        if ((udp4 = lsock(AF_INET, SOCK_DGRAM, 0)) < 0) die("socket");
        getsockname(udp4, (void *)&a, &l);
        port_be = a.sin_port;
        if ((tcp4 = lsock(AF_INET, SOCK_STREAM, port_be)) >= 0) {
            udp6 = lsock(AF_INET6, SOCK_DGRAM, port_be);
            tcp6 = lsock(AF_INET6, SOCK_STREAM, port_be);
            return;
        }
        close(udp4);
    }
    die("no free port");
}

/* ---------- tracing ---------- */

/* Android tags heap pointers in the top byte */
static uint64_t untag(uint64_t p) { return p & 0x00ffffffffffffffULL; }

static int peek(pid_t t, uint64_t a, void *b, size_t n) {
    struct iovec l = { b, n }, r = { (void *)untag(a), n };
    return process_vm_readv(t, &l, 1, &r, 1, 0) == (ssize_t)n ? 0 : -1;
}

/* The change is left in CMD's memory on purpose: resolvers such as musl's compare
 * the reply's source address with the address they sent to. */
static void fix_addr(pid_t t, uint64_t a, uint64_t len) {
    union { struct sockaddr_in v4; struct sockaddr_in6 v6; long w[3]; } s;
    int words = 1;
    if (!a || len < sizeof s.v4 || peek(t, a, &s, sizeof s.v4)) return;
    if (s.v4.sin_port != htons(53)) return;
    if (s.v4.sin_family == AF_INET) {
        if (!wanted(AF_INET, &s.v4.sin_addr)) return;
        s.v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else if (s.v4.sin_family == AF_INET6) {
        if (len < 24 || peek(t, a, &s, 24)) return;
        struct in6_addr *p = &s.v6.sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(p)) {
            if (!wanted(AF_INET, &p->s6_addr[12])) return;
            memcpy(&p->s6_addr[12], (uint8_t[]){ 127, 0, 0, 1 }, 4);
        } else {
            if (!wanted(AF_INET6, p) || udp6 < 0 || tcp6 < 0) return;
            *p = in6addr_loopback;
        }
        words = 3;
    } else return;
    s.v4.sin_port = port_be;
    for (int i = 0; i < words; i++)  /* POKE also works on read-only pages */
        ptrace(PTRACE_POKEDATA, t, (void *)(untag(a) + i * 8), (void *)s.w[i]);
}
static void fix_msg(pid_t t, uint64_t m) {
    struct msghdr h;
    if (m && !peek(t, m, &h, sizeof h)) fix_addr(t, (uint64_t)h.msg_name, h.msg_namelen);
}

struct regs { uint64_t x[31], sp, pc, pstate; };
static int getregs(pid_t t, struct regs *r) {
    struct iovec v = { r, sizeof *r };
    return ptrace(PTRACE_GETREGSET, t, (void *)NT_PRSTATUS, &v);
}
static void on_syscall(pid_t t) {
    struct regs r;
    if (getregs(t, &r)) return;
    switch (r.x[8]) {
    case __NR_connect: fix_addr(t, r.x[1], (uint32_t)r.x[2]); break;
    case __NR_sendto:  fix_addr(t, r.x[4], (uint32_t)r.x[5]); break;
    case __NR_sendmsg: fix_msg(t, r.x[1]); break;
    case __NR_sendmmsg:
        for (uint32_t i = 0; i < (uint32_t)r.x[2] && i < 1024; i++)
            fix_msg(t, r.x[1] + i * sizeof(struct mmsghdr));
    }
}
/* Android skipped the syscall and raised SIGSYS. Supply a result instead. */
static int on_blocked(pid_t t) {
    siginfo_t si; struct regs r;
    if (ptrace(PTRACE_GETSIGINFO, t, 0, &si) || si.si_code != 1 /* SYS_SECCOMP */ || getregs(t, &r)) return 0;
    long res = -ENOSYS; int n = 0; uint32_t id = getuid();
    switch (si.si_syscall) {
    case __NR_setgid: case __NR_setuid: n = 1; break;
    case __NR_setregid: case __NR_setreuid: n = 2; break;
    case __NR_setresgid: case __NR_setresuid: n = 3; break;
    case __NR_setfsuid: case __NR_setfsgid: res = id; break;
    case __NR_setgroups: res = -EPERM; break;
    }
    if (n) {                         /* app uid == gid; "change to myself" succeeds */
        res = 0;
        for (int i = 0; i < n; i++)
            if ((uint32_t)r.x[i] != id && !(n > 1 && (uint32_t)r.x[i] == ~0u)) res = -EPERM;
    }
    r.x[0] = res;
    struct iovec v = { &r, sizeof r };
    return !ptrace(PTRACE_SETREGSET, t, (void *)NT_PRSTATUS, &v);
}

static void install_filter(void) {
#define NR offsetof(struct seccomp_data, nr)
#define A4 offsetof(struct seccomp_data, args[4])
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 9),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendmsg, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendmmsg, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendto, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, A4),          /* sendto without address: skip */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, A4 + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
    };
    struct sock_fprog p = { sizeof f / sizeof *f, f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p)) die("seccomp");
}

static void forward(int s) { if (child > 0) kill(child, s); }

/* The process our caller sees. A second process traces CMD and answers DNS; it tells
 * us CMD's pid, when CMD stops (Ctrl-Z) and how it exited. That way we return when CMD
 * does, while anything CMD left in the background keeps working. */
enum { M_PID, M_STOP, M_EXIT };
static void tell(int fd, int what, int val) {
    int m[2] = { what, val };
    while (write(fd, m, sizeof m) < 0 && errno == EINTR) ;
}
static int front(int fd) {
    int m[2];
    for (;;) {
        ssize_t n = read(fd, m, sizeof m);
        if (n < 0 && errno == EINTR) continue;
        if (n != sizeof m) return 125;               /* tracer failed; it printed why */
        if (m[0] == M_EXIT) return m[1];
        if (m[0] == M_STOP) { raise(SIGSTOP); continue; }
        child = m[1];
        /* Terminal keys reach CMD directly; it decides what they do */
        signal(SIGINT, SIG_IGN); signal(SIGQUIT, SIG_IGN); signal(SIGTSTP, SIG_IGN);
        signal(SIGTERM, forward); signal(SIGHUP, forward);
    }
}

static const char usage[] =
    "usage: netdns [-d ADDR]... [-c FILE] COMMAND [ARGS...]\n"
    "\n"
    "Run COMMAND with its DNS queries to localhost answered by Android's resolver.\n"
    "\n"
    "  -d, --dns ADDR     answer queries sent to this DNS server instead of localhost;\n"
    "                     repeatable. An IP address, 'localhost' or a quoted glob:\n"
    "                     8.8.8.8, '8.8.*', '2001:4860:*', '*' for all\n"
    "  -c, --config FILE  read addresses from FILE, not ~/.config/netdns.conf\n"
    "                     (config files are not used with -d)\n"
    "  -h, --help         show this help\n";

int main(int argc, char **argv) {
    static const struct option lo[] = {
        { "dns", 1, 0, 'd' }, { "config", 1, 0, 'c' }, { "help", 0, 0, 'h' }, { 0, 0, 0, 0 } };
    const char *conf = NULL;
    for (int o; (o = getopt_long(argc, argv, "+d:c:h", lo, NULL)) != -1;) {
        if (o == 'd') add_pats(optarg, "-d");
        else if (o == 'c') conf = optarg;
        else { fputs(usage, o == 'h' ? stdout : stderr); return o == 'h' ? 0 : 125; }
    }
    argv += optind;
    if (!*argv) { fputs(usage, stderr); return 125; }
    if (!npats) read_config(conf);                   /* -d, else config, else localhost */
    if (!npats) add_pat("localhost", "default");
    int pfd[2], cfd[2];
    open_socks();
    if (pipe2(cfd, O_CLOEXEC)) die("pipe");
    pid_t tracer = fork();
    if (tracer < 0) die("fork");
    if (tracer) { close(cfd[1]); return front(cfd[0]); }
    close(cfd[0]);
    prctl(PR_SET_PDEATHSIG, SIGKILL);                /* front killed: take CMD down too */
    if (pipe2(pfd, O_CLOEXEC)) die("pipe");
    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (!pid) {
        char c;
        close(pfd[1]);
        if (read(pfd[0], &c, 1) != 1) _exit(125);
        install_filter();
        execvp(argv[0], argv);
        int e = errno;
        fprintf(stderr, "netdns: %s: %s\n", argv[0], strerror(e));
        _exit(e == ENOENT ? 127 : 126);
    }
    close(pfd[0]);
    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_TRACESECCOMP | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
               PTRACE_O_TRACECLONE | PTRACE_O_EXITKILL))
        die("cannot trace (already inside netdns, proot or a debugger?)");
    signal(SIGINT, SIG_IGN); signal(SIGQUIT, SIG_IGN); signal(SIGTSTP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN); signal(SIGTTIN, SIG_IGN); signal(SIGTTOU, SIG_IGN);
    signal(SIGTERM, SIG_IGN); signal(SIGHUP, SIG_IGN);
    tell(cfd[1], M_PID, pid);
    pthread_t th;
    if (pthread_create(&th, NULL, dns_loop, NULL)) die("thread");
    if (write(pfd[1], "x", 1) != 1) die("pipe");
    close(pfd[1]);

    int st;
    for (;;) {
        pid_t t = waitpid(-1, &st, __WALL);
        if (t < 0) { if (errno == EINTR) continue; break; }   /* ECHILD: everything has exited */
        if (!WIFSTOPPED(st)) {
            if (t == pid) {                          /* let go of the terminal, then report */
                int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
                for (int i = 0; i < 3; i++) dup2(nul, i);
                setsid();
                prctl(PR_SET_PDEATHSIG, 0);
                signal(SIGTERM, SIG_DFL);
                tell(cfd[1], M_EXIT, WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
            }
            continue;
        }
        int sig = WSTOPSIG(st), ev = st >> 16;
        if (ev == PTRACE_EVENT_SECCOMP) { on_syscall(t); sig = 0; }
        else if (ev == PTRACE_EVENT_STOP) {
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
                ptrace(PTRACE_LISTEN, t, 0, 0);
                if (t == pid) tell(cfd[1], M_STOP, 0);   /* let our shell see the stop */
                continue;
            }
            sig = 0;
        }
        else if (ev) sig = 0;
        else if (sig == SIGSYS && on_blocked(t)) sig = 0;
        ptrace(PTRACE_CONT, t, 0, (void *)(long)sig);
    }
    return 0;
}
