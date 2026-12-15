#ifndef PROBE_C_H
#define PROBE_C_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Runs the sandbox boundary probe, writes a plain-text report into out,
   returns the number of escape-evidence lines (0 = baseline sandbox holds).
   extra_service may be NULL. */
int portolan_probe_run(char *out, size_t cap, const char *extra_service);

#ifdef __cplusplus
}
#endif

#endif
