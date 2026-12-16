/* Minimal static PID 1 for isolated MIPS Linux tests; not shipped to routers.
 * Serial protocol: RUN token hexargv... or FETCH token url destination.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static void load_module(const char *name) {
    struct utsname uts;
    char path[256];
    uname(&uts);
    snprintf(path, sizeof(path), "/lib/modules/%s/%s.ko", uts.release, name);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("module %s: %s\n", path, strerror(errno));
        return;
    }
#ifdef SYS_finit_module
    int r = (int)syscall(SYS_finit_module, fd, "", 0);
#else
    struct stat st;
    fstat(fd, &st);
    void *bytes = malloc((size_t)st.st_size);
    ssize_t n = read(fd, bytes, (size_t)st.st_size);
    int r = (int)syscall(SYS_init_module, bytes, n, "");
    free(bytes);
#endif
    printf("module %s: %d errno=%d\n", name, r, r ? errno : 0);
    close(fd);
}

static void network_setup(void) {
    load_module("mii");
    load_module("pcnet32");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return;
    struct ifreq req;
    memset(&req, 0, sizeof(req));
    strcpy(req.ifr_name, "eth0");
    struct sockaddr_in *addr = (struct sockaddr_in *)&req.ifr_addr;
    addr->sin_family = AF_INET;
    inet_pton(AF_INET, "10.0.2.15", &addr->sin_addr);
    if (ioctl(s, SIOCSIFADDR, &req)) perror("SIOCSIFADDR");
    inet_pton(AF_INET, "255.255.255.0", &addr->sin_addr);
    if (ioctl(s, SIOCSIFNETMASK, &req)) perror("SIOCSIFNETMASK");
    if (!ioctl(s, SIOCGIFFLAGS, &req)) {
        req.ifr_flags |= IFF_UP | IFF_RUNNING;
        if (ioctl(s, SIOCSIFFLAGS, &req)) perror("SIOCSIFFLAGS");
    }
    struct rtentry route;
    memset(&route, 0, sizeof(route));
    ((struct sockaddr_in *)&route.rt_dst)->sin_family = AF_INET;
    ((struct sockaddr_in *)&route.rt_genmask)->sin_family = AF_INET;
    struct sockaddr_in *gateway = (struct sockaddr_in *)&route.rt_gateway;
    gateway->sin_family = AF_INET;
    inet_pton(AF_INET, "10.0.2.2", &gateway->sin_addr);
    route.rt_flags = RTF_UP | RTF_GATEWAY;
    route.rt_dev = "eth0";
    if (ioctl(s, SIOCADDRT, &route) && errno != EEXIST) perror("SIOCADDRT");
    close(s);
    FILE *f = fopen("/etc/resolv.conf", "w");
    if (f) { fputs("nameserver 10.0.2.3\n", f); fclose(f); }
}

static int fetch(const char *url, const char *destination) {
    char host[80], path[1024];
    unsigned port = 80;
    if (sscanf(url, "http://%79[^:/]:%u/%1023[^\n]", host, &port, path) != 3) {
        fprintf(stderr, "FETCH requires explicit numeric host:port HTTP URL\n");
        return 2;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) return 2;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 1;
    struct timeval timeout = { 15, 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr))) {
        perror("FETCH connect"); close(sock); return 1;
    }
    char request[1200];
    int length = snprintf(request, sizeof(request),
        "GET /%s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host);
    if (write(sock, request, (size_t)length) != length) {
        perror("FETCH write"); close(sock); return 1;
    }
    char header[8192];
    size_t used = 0;
    while (used < sizeof(header) - 1) {
        if (read(sock, header + used, 1) != 1) break;
        ++used;
        if (used >= 4 && !memcmp(header + used - 4, "\r\n\r\n", 4)) break;
    }
    header[used] = 0;
    if (!strstr(header, " 200 ")) {
        fprintf(stderr, "FETCH HTTP error: %s\n", header); close(sock); return 1;
    }
    int fd = open(destination, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) { perror("FETCH open"); close(sock); return 1; }
    char buffer[4096];
    ssize_t n;
    size_t count = 0;
    int status = 0;
    while ((n = read(sock, buffer, sizeof(buffer))) > 0) {
        if (write(fd, buffer, (size_t)n) != n) {
            perror("FETCH file write"); status = 1; break;
        }
        count += (size_t)n;
    }
    if (n < 0) { perror("FETCH read"); status = 1; }
    close(sock); close(fd);
    printf("FETCH wrote %zu bytes to %s\n", count, destination);
    return status;
}

static int builtin(char **argv) {
    if (!argv[0]) return 0;
    if (!strcmp(argv[0], "uname")) {
        struct utsname u;
        if (uname(&u)) return 1;
        printf("%s %s %s %s %s\n", u.sysname, u.nodename, u.release, u.version, u.machine);
        return 0;
    }
    if (!strcmp(argv[0], "cat")) {
        for (int i = 1; argv[i]; ++i) {
            FILE *f = fopen(argv[i], "r");
            if (!f) { perror(argv[i]); return 1; }
            char b[4096]; size_t n;
            while ((n = fread(b, 1, sizeof(b), f))) fwrite(b, 1, n, stdout);
            fclose(f);
        }
        return 0;
    }
    if (!strcmp(argv[0], "ls")) {
        DIR *dir = opendir(argv[1] ? argv[1] : "/");
        if (!dir) { perror("ls"); return 1; }
        struct dirent *entry;
        while ((entry = readdir(dir))) printf("%s\n", entry->d_name);
        closedir(dir); return 0;
    }
    if (!strcmp(argv[0], "grep") && argv[1] && argv[2]) {
        FILE *f = fopen(argv[2], "r");
        if (!f) { perror(argv[2]); return 1; }
        char line[4096]; int found = 0;
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, argv[1])) { fputs(line, stdout); found = 1; }
        }
        fclose(f); return !found;
    }
    if (!strcmp(argv[0], "mkdir") && argv[1]) return mkdir(argv[1], 0755) && errno != EEXIST;
    if (!strcmp(argv[0], "rm") && argv[1]) return unlink(argv[1]) ? 1 : 0;
    if (!strcmp(argv[0], "chmod") && argv[1] && argv[2])
        return chmod(argv[2], (mode_t)strtoul(argv[1], NULL, 8)) ? 1 : 0;
    if (!strcmp(argv[0], "FETCH") && argv[1] && argv[2]) return fetch(argv[1], argv[2]);
    if (!strcmp(argv[0], "true")) return 0;
    if (!strcmp(argv[0], "false")) return 1;
    if (!strcmp(argv[0], "kill") && argv[1]) return kill((pid_t)atoi(argv[1]), SIGTERM) ? 1 : 0;
    if (!strcmp(argv[0], "BACKGROUND") && argv[1]) {
        pid_t pid = fork();
        if (pid < 0) return 1;
        if (!pid) {
            char path[128];
            snprintf(path, sizeof(path), "/tmp/guest-job-%d.log", (int)getpid());
            int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd >= 0) {
                dup2(fd, STDOUT_FILENO); dup2(fd, STDERR_FILENO);
                if (fd > 2) close(fd);
            }
            int input = open("/dev/null", O_RDONLY);
            if (input >= 0) {
                dup2(input, STDIN_FILENO);
                if (input > 2) close(input);
            }
            execv(argv[1], argv + 1);
            perror(argv[1]);
            _exit(127);
        }
        printf("Started guest job pid=%d log=/tmp/guest-job-%d.log\n", (int)pid, (int)pid);
        return 0;
    }
    return -1;
}

static int execute(char **argv) {
    int status = builtin(argv);
    if (status >= 0) return status;
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (!pid) {
        execv(argv[0], argv);
        fprintf(stderr, "exec %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) return 1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) {
        printf("Child signal %d\n", WTERMSIG(status));
        return 128 + WTERMSIG(status);
    }
    return 1;
}

static char *decode(char *s) {
    size_t n = strlen(s);
    if (n % 2) return NULL;
    char *out = malloc(n / 2 + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < n; i += 2) {
        char pair[3] = {s[i], s[i + 1], 0};
        char *end;
        unsigned long value = strtoul(pair, &end, 16);
        if (*end) { free(out); return NULL; }
        out[i / 2] = (char)value;
    }
    out[n / 2] = 0;
    return out;
}

int main(void) {
    mkdir("/dev", 0755);
    mknod("/dev/console", S_IFCHR | 0600, (dev_t)((5 << 8) | 1));
    int console = open("/dev/console", O_RDWR);
    if (console >= 0) {
        dup2(console, STDIN_FILENO); dup2(console, STDOUT_FILENO); dup2(console, STDERR_FILENO);
        if (console > 2) close(console);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    struct termios term;
    if (!tcgetattr(STDIN_FILENO, &term)) {
        term.c_lflag &= ~(ECHO | ECHONL);
        term.c_lflag |= ICANON;
        tcsetattr(STDIN_FILENO, TCSANOW, &term);
    }
    mkdir("/proc", 0755); mkdir("/sys", 0755); mkdir("/tmp", 0755); mkdir("/etc", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mknod("/dev/null", S_IFCHR | 0666, (dev_t)((1 << 8) | 3));
    mknod("/dev/zero", S_IFCHR | 0666, (dev_t)((1 << 8) | 5));
    mknod("/dev/random", S_IFCHR | 0666, (dev_t)((1 << 8) | 8));
    mknod("/dev/urandom", S_IFCHR | 0666, (dev_t)((1 << 8) | 9));
    network_setup();
    puts("UU_TEST_GUEST_READY interface=eth0 ip=10.0.2.15");
    char line[16384];
    while (1) {
        if (!fgets(line, sizeof(line), stdin)) {
            clearerr(stdin); usleep(10000); continue;
        }
        char *save;
        char *type = strtok_r(line, " \t\r\n", &save);
        if (!type || strcmp(type, "RUN")) continue;
        char *token = strtok_r(NULL, " \t\r\n", &save);
        if (!token) continue;
        char *argv[65] = {0}; int argc = 0;
        char *arg;
        while ((arg = strtok_r(NULL, " \t\r\n", &save)) && argc < 64) {
            argv[argc] = decode(arg);
            if (!argv[argc]) break;
            ++argc;
        }
        printf("\nUU_BEGIN_%s\n", token);
        int status = execute(argv);
        printf("\nUU_END_%s:%d\n", token, status);
        for (int i = 0; i < argc; ++i) free(argv[i]);
    }
}
