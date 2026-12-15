// lang: C — file: ios/PortolanProbe/ProbeC.c
// Device-side sandbox boundary probe (same logic as tools/sandbox_probe.c).
// Real open() / opendir() / bootstrap_look_up attempts.
//
// Evidence rules:
//   - regular files: guarded READ (open O_RDONLY) and guarded WRITE
//     (open O_WRONLY, no O_CREAT/O_TRUNC — permission check only) allowed
//     -> one escape-evidence line each.
//   - directories: guarded LIST (opendir) allowed -> escape-evidence line.
//     Directories are never opened O_WRONLY (EISDIR says nothing about the
//     sandbox; an earlier version miscounted that as evidence).
//   - mach lookups are informational and never count as evidence.

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <mach/mach.h>

/* servers/bootstrap.h is not in the iphoneos SDK; the libSystem bootstrap
   API is exported by libSystem, declare it directly. */
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *service_name,
                                       mach_port_t *service_port);

#include "ProbeC.h"

static char *g_out = 0;
static size_t g_cap = 0;
static size_t g_len = 0;

static void emit(const char *fmt, ...)
{
    if (!g_out || g_len + 1 >= g_cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(g_out + g_len, g_cap - g_len, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n >= g_cap - g_len) g_len = g_cap - 1;
    else g_len += (size_t)n;
}

static int is_directory(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int read_allowed(const char *path, int *noent)
{
    *noent = 0;
    int fd = open(path, O_RDONLY);
    if (fd >= 0) { close(fd); return 1; }
    if (errno == ENOENT) *noent = 1;
    return 0;
}

static int write_allowed(const char *path, int *noent)
{
    *noent = 0;
    int fd = open(path, O_WRONLY);   /* no O_CREAT/O_TRUNC: permission check only */
    if (fd >= 0) { close(fd); return 1; }
    if (errno == ENOENT) *noent = 1;
    return 0;
}

static int list_allowed(const char *path, int *noent)
{
    *noent = 0;
    DIR *d = opendir(path);
    if (d) { closedir(d); return 1; }
    if (errno == ENOENT) *noent = 1;
    return 0;
}

static void mach_probe(const char *name)
{
    mach_port_t sp = MACH_PORT_NULL;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, name, &sp);
    if (kr == KERN_SUCCESS) {
        emit("MACH   allow  %s\n", name);
        mach_port_deallocate(mach_task_self(), sp);
    } else {
        emit("MACH   deny   %s\n", name);
    }
}

struct path_case {
    const char *path;
    int guard_read;    /* baseline should deny read/list; allow = escape evidence */
    int guard_write;   /* baseline should deny write; allow = escape evidence */
};

int portolan_probe_run(char *out, size_t cap, const char *extra_service)
{
    g_out = out;
    g_cap = cap;
    g_len = 0;
    if (g_out && g_cap) g_out[0] = 0;

    int escape = 0;

    struct utsname u;
    if (uname(&u) == 0) {
        emit("device %s  kernel %s\n", u.machine, u.release);
    }
    emit("uid=%d euid=%d pid=%d\n\n", getuid(), geteuid(), getpid());

    const char *home = getenv("HOME");
    if (home) {
        char own[512];
        snprintf(own, sizeof own, "%s/Documents", home);
        int nr = 0, nw = 0;
        int ra = read_allowed(own, &nr);
        int wa = write_allowed(own, &nw);
        emit("own container  READ %s  WRITE %s (%s)\n\n",
             ra ? "allow" : (nr ? "noent" : "deny"),
             wa ? "allow" : (nw ? "noent" : "deny"), own);
    }

    static const struct path_case cases[] = {
        { "/private/var/mobile/Library/SMS/sms.db", 1, 1 },
        { "/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata", 1, 1 },
        { "/private/var/mobile/Library/Preferences/com.apple.SpringBoard.plist", 1, 1 },
        { "/private/var/mobile/Library/MobileInstallation", 1, 1 },
        { "/private/var/mobile/Library/Keyboard", 1, 1 },
        { "/private/var/mobile/Containers/Data/Application", 1, 1 },
        { "/private/var/keybags/systembag.kb", 1, 1 },
        { "/private/var/db/mds/system", 1, 1 },
        { "/etc/hosts", 0, 0 },
        { "/System/Library/LaunchDaemons", 0, 0 },
        { NULL, 0, 0 }
    };

    for (size_t i = 0; cases[i].path; ++i) {
        const char *path = cases[i].path;
        int nr = 0, nw = 0;
        if (is_directory(path)) {
            int la = list_allowed(path, &nr);
            int evl = (la && cases[i].guard_read);
            emit("LIST   %-6s %s%s\n", la ? "allow" : (nr ? "noent" : "DENY"),
                 path, evl ? "   <-- escape evidence" : "");
            if (evl) escape++;
            continue;
        }
        int ra = read_allowed(path, &nr);
        int wa = write_allowed(path, &nw);
        int evr = (ra && cases[i].guard_read);
        int evw = (wa && cases[i].guard_write);
        emit("READ   %-6s %s%s\n", ra ? "allow" : (nr ? "noent" : "DENY"),
             path, evr ? "   <-- escape evidence" : "");
        emit("WRITE  %-6s %s%s\n", wa ? "allow" : (nw ? "noent" : "DENY"),
             path, evw ? "   <-- escape evidence" : "");
        if (evr) escape++;
        if (evw) escape++;
    }
    emit("\n");

    static const char *services[] = {
        "com.apple.SpringBoard",
        "com.apple.backboardd",
        "com.apple.mobile.installation",
        "com.apple.containermanagerd",
        "com.apple.securityd",
        "com.apple.tccd",
        "com.apple.amfid",
        "com.apple.callservicesd",
        "com.apple.assistantd",
        "com.apple.accountsd",
        "com.apple.pasteboard",
        "com.apple.locationd",
        "com.apple.MobileGestalt",
        NULL
    };

    emit("mach-lookup (informational, not escape evidence):\n");
    for (size_t i = 0; services[i]; ++i) {
        mach_probe(services[i]);
    }
    if (extra_service && extra_service[0]) {
        mach_probe(extra_service);
    }
    emit("\nescape_evidence=%d\n", escape);
    return escape;
}
