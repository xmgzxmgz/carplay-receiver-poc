#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "crypto.h"
#include "mdns.h"
#include "rtsp.h"
#include "tlv8.h"

static volatile int g_running = 1;
static void on_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static void usage(const char *argv0) {
    printf("usage: %s [--selftest] [--rtsp-port N] [--identity FILE] [--no-mdns] [--device-id MAC]\n", argv0);
}

int main(int argc, char **argv) {
    int selftest = 0, use_mdns = 1, rtsp_port = 7000;
    const char *identity_path = "airplay-identity.bin";
    const char *device_id = "AA:BB:CC:DD:EE:FF";

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) selftest = 1;
        else if (!strcmp(argv[i], "--no-mdns")) use_mdns = 0;
        else if (!strcmp(argv[i], "--rtsp-port") && i + 1 < argc) rtsp_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--identity") && i + 1 < argc) identity_path = argv[++i];
        else if (!strcmp(argv[i], "--device-id") && i + 1 < argc) device_id = argv[++i];
        else { usage(argv[0]); return 2; }
    }

    printf("== AirPlay / CarPlay receiver PoC ==\n");
    if (selftest) {
        int fails = crypto_selftest();
        printf(fails == 0 ? "[OK] crypto self-test passed\n" : "[ERR] %d self-test failure(s)\n", fails);
        return fails == 0 ? 0 : 1;
    }

    airplay_identity id;
    memset(&id, 0, sizeof(id));
    if (crypto_identity_load(&id, identity_path) != 0) {
        if (crypto_identity_generate(&id) != 0) {
            fprintf(stderr, "failed to generate Ed25519 identity\n");
            return 1;
        }
        if (crypto_identity_save(&id, identity_path) != 0) {
            fprintf(stderr, "warning: could not persist identity to %s\n", identity_path);
        }
    }
    printf("[id] Ed25519 identity: ");
    for (int i = 0; i < IDENTITY_PUB_LEN; i++) printf("%02X", id.pub[i]);
    printf("\n");

    if (use_mdns) {
        mdns_cfg mcfg = {.name = "CarPlay PoC", .device_id = device_id, .model = "AppleTV6,2",
                         .port = rtsp_port, .id = &id};
        if (mdns_start(&mcfg) != 0) fprintf(stderr, "warning: mDNS advertise failed\n");
    }

    signal(SIGINT, on_sig);
    signal(SIGPIPE, SIG_IGN);

    rtsp_server_cfg cfg = {.port = rtsp_port, .id = &id, .device_id = device_id, .name = "CarPlay PoC"};
    printf("[rtsp] serving; press Ctrl-C to stop\n");
    return rtsp_server_run(&cfg);
}
