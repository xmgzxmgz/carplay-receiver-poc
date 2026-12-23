#ifndef RTSP_H
#define RTSP_H

#include <stdint.h>

#include "crypto.h"

typedef struct {
    int port;                  /* RTSP TCP port, default 7000 */
    const airplay_identity *id;
    const char *device_id;     /* MAC-like string, e.g. "AA:BB:CC:DD:EE:FF" */
    const char *name;          /* device name */
} rtsp_server_cfg;

/* Runs the blocking accept loop. Returns non-zero on fatal error. */
int rtsp_server_run(const rtsp_server_cfg *cfg);

#endif
