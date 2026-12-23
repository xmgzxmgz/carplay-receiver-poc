#ifndef MDNS_H
#define MDNS_H

#include "crypto.h"

typedef struct {
    const char *name;      /* service instance name */
    const char *device_id; /* MAC-like */
    const char *model;
    int port;              /* RTSP port */
    const airplay_identity *id;
} mdns_cfg;

/* Starts a background thread advertising _airplay._tcp via Bonjour.
 * Returns 0 on success (thread started). macOS only (dns_sd). */
int mdns_start(const mdns_cfg *cfg);
void mdns_stop(void);

#endif
