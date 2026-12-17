/*
 * Test harness for patch 0006. Not part of the image.
 *
 * Usage: hostkey-harness <host> <port> <known-hosts-line-file> <patched|unpatched>
 *
 * It includes guac_common_ssh_hostkey_prefs() EXACTLY as the patch adds it (the test
 * script extracts it from patches/0006-*.diff into hostkey-prefs.inc), and then does what
 * guac_common_ssh_create_session and guac_common_ssh_verify_host_key do around the
 * handshake: method_pref before libssh2_session_handshake (mode "patched" only), then
 * libssh2_knownhost_readline + libssh2_knownhost_checkp with the same flags.
 * Prints "negotiated=<type> check=<MATCH|MISMATCH|NOTFOUND|FAILURE|NOHOSTKEY>" and exits 0 on MATCH.
 */
#include <libssh2.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "hostkey-prefs.inc"

int main(int argc, char** argv) {

    if (argc != 5) { fprintf(stderr, "usage\n"); return 2; }
    const char* host = argv[1];
    int port = atoi(argv[2]);

    /* an empty or missing line means "no host key supplied" */
    char line[4096] = "";
    FILE* f = fopen(argv[3], "r");
    if (f) { if (!fgets(line, sizeof(line), f)) line[0] = '\0'; fclose(f); }
    line[strcspn(line, "\r\n")] = '\0';

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, host, &sa.sin_addr);
    if (connect(fd, (struct sockaddr*) &sa, sizeof(sa))) { perror("connect"); return 2; }

    libssh2_init(0);
    printf("libssh2=%s ", libssh2_version(0));
    LIBSSH2_SESSION* session = libssh2_session_init();

    if (strcmp(argv[4], "patched") == 0) {
        const char* prefs = guac_common_ssh_hostkey_prefs(line);
        if (prefs != NULL && libssh2_session_method_pref(session, LIBSSH2_METHOD_HOSTKEY, prefs))
            printf("method_pref failed for %s ", prefs);
    }

    if (libssh2_session_handshake(session, fd)) { printf("handshake=FAILED\n"); return 1; }

    size_t len;
    int type;
    const char* key = libssh2_session_hostkey(session, &len, &type);
    const char* names[] = { "unknown", "rsa", "dss", "ecdsa-256", "ecdsa-384", "ecdsa-521", "ed25519" };
    printf("negotiated=%s ", type >= 0 && type <= 6 ? names[type] : "other");

    if (line[0] == '\0') { printf("check=NOHOSTKEY\n"); return 0; }

    LIBSSH2_KNOWNHOSTS* kh = libssh2_knownhost_init(session);
    int rl = libssh2_knownhost_readline(kh, line, strlen(line), LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    if (rl != 0) { printf("check=READLINE_FAILED(%d)\n", rl); return 1; }
    int c = libssh2_knownhost_checkp(kh, host, port, key, len,
            LIBSSH2_KNOWNHOST_TYPE_PLAIN | LIBSSH2_KNOWNHOST_KEYENC_RAW, NULL);
    printf("check=%s\n", c == LIBSSH2_KNOWNHOST_CHECK_MATCH ? "MATCH" :
            c == LIBSSH2_KNOWNHOST_CHECK_MISMATCH ? "MISMATCH" :
            c == LIBSSH2_KNOWNHOST_CHECK_NOTFOUND ? "NOTFOUND" : "FAILURE");
    return c == LIBSSH2_KNOWNHOST_CHECK_MATCH ? 0 : 1;

}
