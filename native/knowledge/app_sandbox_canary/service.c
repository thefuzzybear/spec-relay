/* Synthetic XPC listener canary. This service must not start an engine. */
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <xpc/xpc.h>

static int denied_socket_action(int outbound) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return (errno == EPERM || errno == EACCES) ? 0 : 1;
    struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET,
                                  .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                                  .sin_port = outbound ? htons(1) : 0};
    int result = outbound ? connect(fd, (struct sockaddr *)&address, sizeof(address))
                          : bind(fd, (struct sockaddr *)&address, sizeof(address));
    int saved_errno = errno;
    close(fd);
    return (result < 0 && (saved_errno == EPERM || saved_errno == EACCES)) ? 0 : 1;
}

static int check_listener(int fd) {
    struct sockaddr_in address = {0};
    socklen_t size = sizeof(address);
    int socket_type = 0;
    socklen_t socket_type_size = sizeof(socket_type);
    if (fd < 0) return 10;
    if (getsockname(fd, (struct sockaddr *)&address, &size) != 0) return 11;
    if (address.sin_family != AF_INET || ntohl(address.sin_addr.s_addr) != INADDR_LOOPBACK ||
        address.sin_port == 0) return 12;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &socket_type, &socket_type_size) != 0) return 13;
    if (socket_type != SOCK_STREAM) return 14;
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    if (poll(&ready, 1, 3000) != 1) return 2;
    int client = accept(fd, NULL, NULL);
    if (client < 0) return 3;
    struct timeval timeout = {.tv_sec = 3, .tv_usec = 0};
    if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        close(client);
        return 4;
    }
    char input = 0;
    int result = (recv(client, &input, 1, 0) == 1 && input == 'Q' && send(client, "R", 1, 0) == 1) ? 0 : 5;
    close(client);
    return result;
}

static void handle_peer(xpc_connection_t peer) {
    xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
        if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) return;
        xpc_object_t reply = xpc_dictionary_create_reply(event);
        if (reply == NULL) return;
        int fd = xpc_dictionary_dup_fd(event, "listener");
        int result = check_listener(fd);
        if (fd >= 0) close(fd);
        xpc_dictionary_set_int64(reply, "status", result);
        xpc_dictionary_set_int64(reply, "bind_denial", denied_socket_action(0));
        xpc_dictionary_set_int64(reply, "connect_denial", denied_socket_action(1));
        xpc_connection_send_message(peer, reply);
        xpc_release(reply);
    });
    xpc_connection_resume(peer);
}

int main(void) {
    xpc_main(handle_peer);
}
