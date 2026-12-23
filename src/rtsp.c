#include "rtsp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bplist.h"
#include "tlv8.h"

#define RTSP_MAX_REQ 8192

static void send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) break;
        p += n;
        len -= (size_t)n;
    }
}

static void send_response(int fd, int code, const char *reason, int cseq, const char *extra_headers,
                          const char *content_type, const uint8_t *body, size_t body_len) {
    char head[1024];
    int n = snprintf(head, sizeof(head),
                     "RTSP/1.0 %d %s\r\nCSeq: %d\r\nServer: AirPlay/220.68\r\n%s%s%sContent-Length: %zu\r\n\r\n",
                     code, reason, cseq, extra_headers ? extra_headers : "",
                     content_type ? "Content-Type: " : "",
                     content_type ? content_type : "",
                     body_len);
    if (content_type) {
        /* insert CRLF after Content-Type value (kept simple: rebuild header) */
        n = snprintf(head, sizeof(head),
                     "RTSP/1.0 %d %s\r\nCSeq: %d\r\nServer: AirPlay/220.68\r\n%sContent-Type: %s\r\nContent-Length: %zu\r\n\r\n",
                     code, reason, cseq, extra_headers ? extra_headers : "", content_type, body_len);
    }
    send_all(fd, head, (size_t)n);
    if (body && body_len) send_all(fd, body, body_len);
}

/* ---- GET /info ---------------------------------------------------------- */

static void handle_info(int fd, int cseq, const rtsp_server_cfg *cfg) {
    /* Features bitmask advertised by an AirPlay receiver (video + photo + mirror).
     * For real CarPlay the iPhone checks the features/model pair; this is a PoC. */
    bplist_writer *w = bplist_new();
    bplist_add_string(w, "deviceID", cfg->device_id);
    bplist_add_int(w, "features", 0x5A7FFFF7LL);
    bplist_add_string(w, "model", "AppleTV6,2");
    bplist_add_string(w, "protovers", "1.0");
    bplist_add_string(w, "srcvers", "220.68");
    bplist_add_int(w, "vv", 2);
    bplist_add_string(w, "pi", "00000000-0000-0000-0000-000000000000");
    if (cfg->id && cfg->id->has_key) {
        bplist_add_data(w, "pk", cfg->id->pub, IDENTITY_PUB_LEN);
    }
    bplist_add_bool(w, "acl", 1);
    bplist_add_string(w, "osvers", "13.4");
    bplist_add_string(w, "name", cfg->name ? cfg->name : "CarPlay PoC");

    uint8_t *body = NULL;
    size_t body_len = 0;
    if (bplist_serialize(w, &body, &body_len) != 0) {
        bplist_free(w);
        send_response(fd, 500, "Internal Server Error", cseq, NULL, NULL, NULL, 0);
        return;
    }
    bplist_free(w);
    send_response(fd, 200, "OK", cseq, NULL, "application/x-apple-binary-plist", body, body_len);
    free(body);
    printf("[rtsp] GET /info -> 200 (%zu bytes bplist)\n", body_len);
}

/* ---- Pair-Setup / Pair-Verify (PoC stubs) ------------------------------- */

static void dump_tlv(const char *tag, const uint8_t *body, size_t len) {
    tlv8_item items[32];
    int n = tlv8_parse(body, len, items, 32);
    if (n < 0) {
        printf("[rtsp] %s: malformed TLV (%zu bytes)\n", tag, len);
        return;
    }
    printf("[rtsp] %s TLV items:", tag);
    for (int i = 0; i < n; i++) {
        printf(" type=0x%02x len=%u", items[i].type, items[i].len);
        if (items[i].type == 0 && items[i].len == 1) printf("(state=%u)", items[i].value[0]);
    }
    printf("\n");
}

static void handle_pair_stub(int fd, int cseq, const uint8_t *body, size_t len, const char *tag) {
    dump_tlv(tag, body, len);
    /* AirPlay pair-setup: M1(state=1) -> M2(state=2); pair-verify: M1(state=1) -> M2(state=2).
     * SRP-6a / Ed25519 exchange is not implemented yet -> reply with TLV error
     * kTLVError_Authentication (2) so the controller fails cleanly instead of hanging. */
    tlv8_buf out;
    tlv8_buf_init(&out);
    tlv8_put_u8(&out, 0x00, 2); /* state = M2 */
    tlv8_put_u8(&out, 0x07, 2); /* error = Authentication */
    send_response(fd, 200, "OK", cseq, NULL, "application/octet-stream", out.data, out.len);
    printf("[rtsp] %s -> TLV state=2 error=2 (SRP/Ed25519 handshake TODO)\n", tag);
    tlv8_buf_free(&out);
}

/* ---- request loop ------------------------------------------------------- */

static void handle_client(int fd, const rtsp_server_cfg *cfg) {
    char buf[RTSP_MAX_REQ * 2];
    size_t used = 0;
    for (;;) {
        ssize_t n = recv(fd, buf + used, sizeof(buf) - used - 1, 0);
        if (n <= 0) break;
        used += (size_t)n;
        buf[used] = 0;

        /* find end of one RTSP message (headers + optional body) */
        char *hdr_end = strstr(buf, "\r\n\r\n");
        if (!hdr_end) continue;
        size_t header_len = (size_t)(hdr_end - buf) + 4;
        size_t content_len = 0;
        char *cl = strcasestr(buf, "Content-Length:");
        if (cl && cl < hdr_end) content_len = (size_t)strtoul(cl + 15, NULL, 10);
        if (used < header_len + content_len) continue; /* wait for body */

        /* request line */
        char method[32] = {0}, uri[256] = {0};
        sscanf(buf, "%31s %255s", method, uri);
        int cseq = 0;
        char *cs = strcasestr(buf, "CSeq:");
        if (cs && cs < hdr_end) cseq = atoi(cs + 5);

        const uint8_t *body = (const uint8_t *)(buf + header_len);
        size_t body_len = content_len;
        printf("[rtsp] %s %s (CSeq %d, body %zu)\n", method, uri, cseq, body_len);

        if (strcmp(method, "OPTIONS") == 0) {
            send_response(fd, 200, "OK", cseq,
                          "Public: ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, "
                          "GET_PARAMETER, SET_PARAMETER, POST, GET\r\n",
                          NULL, NULL, 0);
        } else if (strcmp(method, "GET") == 0 && strcmp(uri, "/info") == 0) {
            handle_info(fd, cseq, cfg);
        } else if (strcmp(method, "POST") == 0 && strcmp(uri, "/pair-setup") == 0) {
            handle_pair_stub(fd, cseq, body, body_len, "POST /pair-setup");
        } else if (strcmp(method, "POST") == 0 && strcmp(uri, "/pair-verify") == 0) {
            handle_pair_stub(fd, cseq, body, body_len, "POST /pair-verify");
        } else if (strcmp(method, "POST") == 0 && strcmp(uri, "/feedback") == 0) {
            send_response(fd, 200, "OK", cseq, NULL, NULL, NULL, 0);
        } else {
            send_response(fd, 501, "Not Implemented", cseq, NULL, NULL, NULL, 0);
        }

        /* consume request bytes */
        size_t consumed = header_len + body_len;
        memmove(buf, buf + consumed, used - consumed);
        used -= consumed;
    }
}

int rtsp_server_run(const rtsp_server_cfg *cfg) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        perror("socket");
        return 1;
    }
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)cfg->port);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(s);
        return 1;
    }
    if (listen(s, 8) < 0) {
        perror("listen");
        close(s);
        return 1;
    }
    printf("[rtsp] listening on tcp/%d\n", cfg->port);
    fflush(stdout);
    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int c = accept(s, (struct sockaddr *)&peer, &plen);
        if (c < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            break;
        }
        printf("[rtsp] connection from %s:%u\n", inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));
        fflush(stdout);
        handle_client(c, cfg);
        close(c);
    }
    close(s);
    return 0;
}
