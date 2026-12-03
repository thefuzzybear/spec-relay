/* Synthetic XPC listener canary. This host does not access an engine or source data. */
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <xpc/xpc.h>

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return 2;
    struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET,
                                  .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(address);
    if (bind(listener, (struct sockaddr *)&address, size) != 0 || listen(listener, 1) != 0 ||
        getsockname(listener, (struct sockaddr *)&address, &size) != 0) return 3;
    xpc_connection_t service = xpc_connection_create(argv[1], dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
    if (service == NULL) return 4;
    xpc_connection_set_event_handler(service, ^(xpc_object_t event) { (void)event; });
    xpc_connection_resume(service);
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_fd(message, "listener", listener);
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int64_t status = -1;
    __block int64_t bind_denial = -1;
    __block int64_t connect_denial = -1;
    xpc_connection_send_message_with_reply(service, message, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0),
        ^(xpc_object_t reply) {
            if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
                xpc_object_t value = xpc_dictionary_get_value(reply, "status");
                if (value != NULL && xpc_get_type(value) == XPC_TYPE_INT64) status = xpc_int64_get_value(value);
                value = xpc_dictionary_get_value(reply, "bind_denial");
                if (value != NULL && xpc_get_type(value) == XPC_TYPE_INT64) bind_denial = xpc_int64_get_value(value);
                value = xpc_dictionary_get_value(reply, "connect_denial");
                if (value != NULL && xpc_get_type(value) == XPC_TYPE_INT64) connect_denial = xpc_int64_get_value(value);
            }
            dispatch_semaphore_signal(done);
        });
    xpc_release(message);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval timeout = {.tv_sec = 3, .tv_usec = 0};
    if (client < 0 || setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0 ||
        connect(client, (struct sockaddr *)&address, size) != 0 || send(client, "Q", 1, 0) != 1) return 5;
    char response = 0;
    int exchange_ok = recv(client, &response, 1, 0) == 1 && response == 'R';
    close(client);
    close(listener);
    int timed_out = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) != 0;
    if (!exchange_ok || timed_out || status != 0 || bind_denial != 0 || connect_denial != 0) {
        fprintf(stderr, "exchange=%d timeout=%d status=%lld bind_denial=%lld connect_denial=%lld\n",
                exchange_ok, timed_out, (long long)status, (long long)bind_denial, (long long)connect_denial);
        return 7;
    }
    xpc_connection_cancel(service);
    xpc_release(service);
    puts("Synthetic listener transfer succeeded.");
    return 0;
}
