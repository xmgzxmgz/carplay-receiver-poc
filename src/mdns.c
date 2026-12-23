#include "mdns.h"

#include <dns_sd.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static DNSServiceRef g_ref = NULL;
static volatile int g_stop = 0;
static pthread_t g_thread;

static void append_txt(uint8_t *buf, size_t *off, size_t cap, const char *kv) {
    size_t l = strlen(kv);
    if (*off + 1 + l > cap) return;
    buf[(*off)++] = (uint8_t)l;
    memcpy(buf + *off, kv, l);
    *off += l;
}

static void *mdns_thread(void *arg) {
    mdns_cfg cfg = *(mdns_cfg *)arg;
    free(arg);

    uint8_t txt[1024];
    size_t txt_len = 0;
    char tmp[256];

    snprintf(tmp, sizeof(tmp), "deviceid=%s", cfg.device_id);
    append_txt(txt, &txt_len, sizeof(txt), tmp);
    append_txt(txt, &txt_len, sizeof(txt), "features=0x5A7FFFF7,0x1E");
    snprintf(tmp, sizeof(tmp), "model=%s", cfg.model ? cfg.model : "AppleTV6,2");
    append_txt(txt, &txt_len, sizeof(txt), tmp);
    append_txt(txt, &txt_len, sizeof(txt), "srcvers=220.68");
    append_txt(txt, &txt_len, sizeof(txt), "vv=2");
    append_txt(txt, &txt_len, sizeof(txt), "protovers=1.0");
    append_txt(txt, &txt_len, sizeof(txt), "flags=0x4");
    append_txt(txt, &txt_len, sizeof(txt), "pi=00000000-0000-0000-0000-000000000000");
    if (cfg.id && cfg.id->has_key) {
        char pk[3 + 64 + 1];
        memcpy(pk, "pk=", 3);
        for (int i = 0; i < IDENTITY_PUB_LEN; i++) sprintf(pk + 3 + i * 2, "%02X", cfg.id->pub[i]);
        pk[3 + 64] = 0;
        append_txt(txt, &txt_len, sizeof(txt), pk);
    }

    DNSServiceErrorType err = DNSServiceRegister(&g_ref, 0, 0, cfg.name ? cfg.name : "CarPlay PoC",
                                                 "_airplay._tcp", "local.", NULL,
                                                 htons((uint16_t)cfg.port),
                                                 (uint16_t)txt_len, txt_len ? txt : NULL,
                                                 NULL, NULL);
    if (err != kDNSServiceErr_NoError) {
        fprintf(stderr, "[mdns] DNSServiceRegister failed: %d\n", (int)err);
        return NULL;
    }
    printf("[mdns] advertising _airplay._tcp.local. name=\"%s\" port=%d\n", cfg.name ? cfg.name : "CarPlay PoC", cfg.port);
    fflush(stdout);
    while (!g_stop) {
        fd_set fds;
        FD_ZERO(&fds);
        int fd = DNSServiceRefSockFD(g_ref);
        FD_SET(fd, &fds);
        struct timeval tv = {0, 200000};
        if (select(fd + 1, &fds, NULL, NULL, &tv) > 0) {
            if (DNSServiceProcessResult(g_ref) != kDNSServiceErr_NoError) break;
        }
    }
    return NULL;
}

int mdns_start(const mdns_cfg *cfg) {
    mdns_cfg *copy = malloc(sizeof(*copy));
    if (!copy) return -1;
    *copy = *cfg;
    g_stop = 0;
    if (pthread_create(&g_thread, NULL, mdns_thread, copy) != 0) {
        free(copy);
        return -1;
    }
    return 0;
}

void mdns_stop(void) {
    g_stop = 1;
    if (g_ref) {
        DNSServiceRefDeallocate(g_ref);
        g_ref = NULL;
    }
}
