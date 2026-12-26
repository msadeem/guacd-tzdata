/*
 * Deterministic harness for patch 0014: users join and leave while another
 * thread is in the middle of a broadcast instruction. Each case runs in its own
 * process: join-race-harness <join|leave|reader>. A hang ends in SIGALRM.
 */
#include <guacamole/client.h>
#include <guacamole/protocol.h>
#include <guacamole/socket.h>
#include <guacamole/user.h>

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HEAD "4.blob,1.1,"
#define TAIL "8.QUFBQUFB;"

static guac_client* client;
static int owner_pipe[2];
static int viewer_pipe[2];
static volatile int done;

static guac_user* make_user(int fd, int owner) {
    guac_user* user = guac_user_alloc();
    user->client = client;
    user->socket = guac_socket_open(fd);
    user->owner = owner;
    return user;
}

static void* join_thread(void* data) {
    guac_client_add_user(client, (guac_user*) data, 0, NULL);
    done = 1;
    return NULL;
}

static void* leave_thread(void* data) {
    guac_client_remove_user(client, (guac_user*) data);
    done = 1;
    return NULL;
}

static void* count_user(guac_user* user, void* data) {
    (*(int*) data)++;
    return NULL;
}

static void* reader_thread(void* data) {
    guac_client_foreach_user(client, count_user, data);
    return NULL;
}

/* Everything received so far on the viewer's end */
static const char* received(void) {
    static char buffer[256];
    ssize_t length = read(viewer_pipe[0], buffer, sizeof(buffer) - 1);
    buffer[length < 0 ? 0 : length] = '\0';
    return buffer;
}

static int result(int ok, const char* what, const char* got) {
    printf("%s %s, viewer received: [%s]\n", ok ? "PASS" : "FAIL", what, got);
    return !ok;
}

/* A viewer joins while an instruction is half written: it must get nothing of
 * that instruction, and all of the next one */
static int case_join(void) {

    pthread_t thread;
    guac_user* viewer = make_user(viewer_pipe[1], 0);

    guac_socket_instruction_begin(client->socket);
    guac_socket_write_string(client->socket, HEAD);
    pthread_create(&thread, NULL, join_thread, viewer);
    usleep(800000); /* more than three promotion ticks */
    guac_socket_write_string(client->socket, TAIL);
    guac_socket_instruction_end(client->socket);
    pthread_join(thread, NULL);
    usleep(600000);

    guac_protocol_send_nop(client->socket);
    guac_socket_flush(client->socket);

    const char* got = received();
    return result(!strcmp(got, "3.nop;"), "join during an instruction", got);

}

/* Adds the viewer and waits until it has been promoted */
static guac_user* add_viewer(void) {
    guac_user* viewer = make_user(viewer_pipe[1], 0);
    guac_client_add_user(client, viewer, 0, NULL);
    usleep(600000);
    return viewer;
}

/* A viewer is removed while an instruction is half written: the removal must
 * wait, and the viewer must get the whole instruction */
static int case_leave(void) {

    pthread_t thread;
    guac_user* viewer = add_viewer();

    guac_socket_instruction_begin(client->socket);
    guac_socket_write_string(client->socket, HEAD);
    pthread_create(&thread, NULL, leave_thread, viewer);
    usleep(500000);
    int early = done;
    guac_socket_write_string(client->socket, TAIL);
    guac_socket_instruction_end(client->socket);
    pthread_join(thread, NULL);
    guac_socket_flush(viewer->socket);

    const char* got = received();
    return result(!early && !strcmp(got, HEAD TAIL),
            "leave during an instruction", got);

}

/* While a removal waits for the instruction to end, the user list must still be
 * readable, both by the writing thread and by other threads */
static int case_reader(void) {

    pthread_t leaver, reader;
    int seen = 0;
    int nested = 0;
    guac_user* viewer = add_viewer();

    guac_socket_instruction_begin(client->socket);
    guac_socket_write_string(client->socket, HEAD);
    pthread_create(&leaver, NULL, leave_thread, viewer);
    usleep(300000);
    pthread_create(&reader, NULL, reader_thread, &seen);
    pthread_join(reader, NULL);
    guac_client_foreach_user(client, count_user, &nested);
    guac_socket_write_string(client->socket, TAIL);
    guac_socket_instruction_end(client->socket);
    pthread_join(leaver, NULL);

    return result(seen >= 1 && nested >= 1 && done,
            "readers while a removal is waiting", "not checked");

}

int main(int argc, char** argv) {

    if (argc != 2)
        return 2;

    alarm(20);
    if (pipe(owner_pipe) || pipe(viewer_pipe))
        return 2;
    fcntl(viewer_pipe[0], F_SETFL, O_NONBLOCK);

    client = guac_client_alloc();
    guac_client_add_user(client, make_user(owner_pipe[1], 1), 0, NULL);
    usleep(600000);

    if (!strcmp(argv[1], "join"))
        return case_join();
    if (!strcmp(argv[1], "leave"))
        return case_leave();
    if (!strcmp(argv[1], "reader"))
        return case_reader();

    return 2;

}
