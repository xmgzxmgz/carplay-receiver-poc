#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "crypto.h"
#include "mdns.h"
#include "mfi_identity.h"
#include "rtsp.h"
#include "tlv8.h"

static volatile int g_running = 1;
static void on_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static void usage(const char *argv0) {
    printf("usage: %s [--selftest] [--rtsp-port N] [--identity FILE] [--no-mdns] [--device-id MAC]\n"
           "          [--mfi-p7b FILE --mfi-pk8 FILE] [--mfi-selftest]\n", argv0);
}

int main(int argc, char **argv) {
    int selftest = 0, use_mdns = 1, mfi_selftest = 0, rtsp_port = 7000;
    const char *identity_path = "airplay-identity.bin";
    const char *device_id = "AA:BB:CC:DD:EE:FF";
    const char *mfi_p7b = NULL, *mfi_pk8 = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) selftest = 1;
        else if (!strcmp(argv[i], "--mfi-selftest")) mfi_selftest = 1;
        else if (!strcmp(argv[i], "--no-mdns")) use_mdns = 0;
        else if (!strcmp(argv[i], "--rtsp-port") && i + 1 < argc) rtsp_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--identity") && i + 1 < argc) identity_path = argv[++i];
        else if (!strcmp(argv[i], "--device-id") && i + 1 < argc) device_id = argv[++i];
        else if (!strcmp(argv[i], "--mfi-p7b") && i + 1 < argc) mfi_p7b = argv[++i];
        else if (!strcmp(argv[i], "--mfi-pk8") && i + 1 < argc) mfi_pk8 = argv[++i];
        else { usage(argv[0]); return 2; }
    }

    printf("== AirPlay / CarPlay receiver PoC ==\n");
    if (selftest) {
        int fails = crypto_selftest();
        printf(fails == 0 ? "[OK] crypto self-test passed\n" : "[ERR] %d self-test failure(s)\n", fails);
        return fails == 0 ? 0 : 1;
    }
    if (mfi_selftest) {
        if (!mfi_p7b || !mfi_pk8) mfi_p7b = "mfi/certificate.p7b", mfi_pk8 = "mfi/identity.pk8";
        int fails = mfi_identity_selftest(mfi_p7b, mfi_pk8);
        printf(fails == 0 ? "[OK] MFi identity self-test passed\n" : "[ERR] %d MFi failure(s)\n", fails);
        return fails == 0 ? 0 : 1;
    }

    mfi_identity mfi;
    memset(&mfi, 0, sizeof(mfi));
    int have_mfi = 0;
    if (mfi_p7b && mfi_pk8) {
        if (mfi_identity_load(&mfi, mfi_p7b, mfi_pk8) == 0) {
            have_mfi = 1;
            printf("[mfi] accessory identity loaded (experimental, shared; P-256, %zu-byte p7b)\n", mfi.p7b_len);
        } else {
            fprintf(stderr, "warning: MFi identity load failed; continuing without it\n");
        }
    } else {
        printf("[mfi] no --mfi-p7b/--mfi-pk8 supplied; CarPlay MFi auth will not be possible\n");
    }
    (void)have_mfi;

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
    int rc = rtsp_server_run(&cfg);
    if (have_mfi) mfi_identity_free(&mfi);
    return rc;
}
