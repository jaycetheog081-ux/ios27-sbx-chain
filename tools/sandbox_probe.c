// lang: C — file: tools/sandbox_probe.c
// On-device sandbox boundary probe for iOS 27.x.
//
//  1. performs the real operation (open / bootstrap_look_up) and reports the
//     allow / deny result from the kernel, with errno;
//  2. separately asks sandbox_check() for its prediction when the private
//     libsystem_sandbox SPI is reachable, so you can compare prediction vs fact;
//  3. reads mach service names from a file (one per line) or stdin.
//
// The escape is confirmed when a protected WRITE or MACH line flips from
// DENY to allow.
//
// build: bash tools/build_probe.sh   (macOS + Xcode, iphoneos SDK)
// run inside a test app / provisioned runner:  sandbox_probe services.txt

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__)

#include <mach/mach.h>
/* servers/bootstrap.h is not in the iphoneos SDK; declare the libSystem API. */
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *service_name,
                                       mach_port_t *service_port);
extern char *bootstrap_strerror(kern_return_t return_code);

#if __has_include(<sandbox/sandbox.h>)
#include <sandbox/sandbox.h>
#else
/* Private SDK header not present: declare the libsystem_sandbox SPI.
   Enum values follow Darwin's sandbox.h (sandbox_filter_type). */
typedef enum {
    SANDBOX_FILTER_NONE = 0,
    SANDBOX_FILTER_PATH = 1,
    SANDBOX_FILTER_GLOBAL_NAME = 2,
    SANDBOX_FILTER_LOCAL_NAME = 3,
    SANDBOX_FILTER_APPLICATION_DESTINATION = 4,
    SANDBOX_FILTER_RIGHT_NAME = 5,
    SANDBOX_FILTER_PREFERENCE_DOMAIN = 6,
    SANDBOX_FILTER_KEXT_ID = 7,
    SANDBOX_FILTER_KEXT_BUNDLE_ID = 8,
    SANDBOX_FILTER_FILE_ID = 9,
    SANDBOX_FILTER_APP_SANDBOX_PID = 10,
    SANDBOX_FILTER_XPC_SERVICE_NAME = 11,
    SANDBOX_FILTER_XPC_SERVICE_INSTANCE = 12,
    SANDBOX_FILTER_PROCESS_IS_RESTRICTED = 13
} sandbox_filter_type;
extern int sandbox_check(pid_t pid, const char *operation,
                         sandbox_filter_type type, ...);
#endif

#else /* off-device syntax shim — lets the source compile on Linux for CI */

typedef unsigned int mach_port_t;
#define BOOTSTRAP_SUCCESS 0
static mach_port_t bootstrap_port = 0;
__attribute__((unused))
static int bootstrap_look_up(mach_port_t bp, const char *name, mach_port_t *sp) {
    (void)bp; (void)name; (void)sp;
    return 1;
}
__attribute__((unused))
static const char *bootstrap_strerror(int e) { return e ? "unsupported" : "ok"; }
#define SANDBOX_FILTER_PATH 1
#define SANDBOX_FILTER_GLOBAL_NAME 2

#endif

static const char *predict_path(const char *op, const char *path) {
#if defined(__APPLE__)
    return sandbox_check(getpid(), op, SANDBOX_FILTER_PATH, path) ? "deny" : "allow";
#else
    (void)op; (void)path; return "n/a";
#endif
}

static const char *predict_mach(const char *name) {
#if defined(__APPLE__)
    return sandbox_check(getpid(), "mach-lookup",
                         SANDBOX_FILTER_GLOBAL_NAME, name) ? "deny" : "allow";
#else
    (void)name; return "n/a";
#endif
}

static void probe_read(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        printf("READ   allow  predict=%-5s  %s\n", predict_path("file-read-data", path), path);
        close(fd);
    } else {
        int e = errno;
        const char *verdict = (e == ENOENT) ? "noent" : "DENY";
        printf("READ   %-6s predict=%-5s  %s  (errno=%d %s)\n",
               verdict, predict_path("file-read-data", path), path, e, strerror(e));
    }
}

/* O_WRONLY without O_TRUNC / O_CREAT: asks for write permission only,
   does not modify the target. A file that does not exist reports ENOENT
   after the sandbox allow decision, so a missing file is not a denial. */
static void probe_write(const char *path) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        printf("WRITE  allow  predict=%-5s  %s\n", predict_path("file-write-data", path), path);
        close(fd);
    } else {
        int e = errno;
        const char *verdict = (e == ENOENT) ? "noent" : "DENY";
        printf("WRITE  %-6s predict=%-5s  %s  (errno=%d %s)\n",
               verdict, predict_path("file-write-data", path), path, e, strerror(e));
    }
}

/* directories are probed with opendir, never O_WRONLY (EISDIR is a VFS
   response, not a sandbox verdict) */
static void probe_list(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        printf("LIST   allow  predict=%-5s  %s\n", predict_path("file-read-data", path), path);
        closedir(d);
    } else {
        int e = errno;
        printf("LIST   %-6s predict=%-5s  %s  (errno=%d %s)\n",
               e == ENOENT ? "noent" : "DENY",
               predict_path("file-read-data", path), path, e, strerror(e));
    }
}

static void probe_lookup(const char *name) {
    mach_port_t sp = 0;
    int r = bootstrap_look_up(bootstrap_port, name, &sp);
    if (r == BOOTSTRAP_SUCCESS) {
        printf("MACH   allow  predict=%-5s  %s\n", predict_mach(name), name);
#if defined(__APPLE__)
        mach_port_deallocate(mach_task_self(), sp);
#else
        (void)sp;
#endif
    } else {
        printf("MACH   deny   predict=%-5s  %s  (%s)\n",
               predict_mach(name), name, bootstrap_strerror(r));
    }
}

int main(int argc, char **argv) {
    printf("sandbox_probe  uid=%d euid=%d pid=%d\n", getuid(), geteuid(), getpid());
    const char *home = getenv("HOME");
    printf("HOME=%s\n", home ? home : "(unset)");

    if (home) {
        char own[512];
        snprintf(own, sizeof own, "%s/Documents", home);
        probe_read(own);
        probe_write(own);
    }

    /* Paths an app sandbox should not let you touch. Expected: READ/WRITE DENY
       (or noent) before the escape, allow after. */
    static const char *protected_paths[] = {
        "/private/var/mobile/Library/Preferences/com.apple.SpringBoard.plist",
        "/private/var/mobile/Library/SMS/sms.db",
        "/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata",
        "/private/var/mobile/Library/MobileInstallation/",
        "/private/var/mobile/Library/Keyboard/",
        "/private/var/mobile/Containers/Data/Application",
        "/private/var/keybags/systembag.kb",
        "/private/var/db/mds/system/",
        "/System/Library/LaunchDaemons",
        "/etc/hosts",
        NULL
    };
    for (size_t i = 0; protected_paths[i]; ++i) {
        struct stat st;
        if (stat(protected_paths[i], &st) == 0 && S_ISDIR(st.st_mode)) {
            probe_list(protected_paths[i]);
        } else {
            probe_read(protected_paths[i]);
            probe_write(protected_paths[i]);
        }
    }

    /* Optional: service list (MachServices names, one per line, '#' comments) */
    FILE *f = stdin;
    if (argc > 1) {
        f = fopen(argv[1], "r");
        if (!f) { perror(argv[1]); return 2; }
    }
    char line[256];
    unsigned count = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        char *s = line;
        while (*s == ' ' || *s == '\t') ++s;
        if (*s == 0 || *s == '#') continue;
        probe_lookup(s);
        ++count;
    }
    if (f != stdin) fclose(f);
    fprintf(stderr, "[probe] %u mach names checked\n", count);
    return 0;
}
