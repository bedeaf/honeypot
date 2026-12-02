#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

using namespace std;

bool send_all(int fd, const char* data, size_t len) {
    while (len > 0) {
        ssize_t s = send(fd, data, len, MSG_NOSIGNAL);

        if (s == -1) {
            if (errno == EINTR) {
                continue; // sinyal kesti, aynı kısmı tekrar dene
            }
            return false;
        }

        data += s;
        len -= static_cast<size_t>(s);
    }
    return true;
}

int main() {
    char buffer[512];
    int session_id = 0;

    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd == -1) {
        perror("socket()");
        return EXIT_FAILURE;
    }

    sockaddr_in addr{};

    addr.sin_family = AF_INET;
    addr.sin_port = htons(2222);

    int result = inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (result != 1) {

        cerr << "IP conversion failed\n";
        close(fd);
        return EXIT_FAILURE;
    }
    int opt = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == -1) {
        perror("setsockopt()");
        close(fd);
        return EXIT_FAILURE;
    }
    int bind_result = bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    if (bind_result == -1) {
        perror("bind()");
        close(fd);
        return EXIT_FAILURE;
    }

    int listen_result = listen(fd, 16);
    if (listen_result == -1) {
        perror("listen()");
        close(fd);
        return EXIT_FAILURE;
    }

    int log_fd = open("honeypot.log", O_WRONLY | O_CREAT | O_APPEND, 0600);

    if (log_fd == -1) {
        perror("open()");
        close(fd);
        return EXIT_FAILURE;
    }

    cout << "Listening on 127.0.0.1:2222\n";

    while (true) {
        sockaddr_in peer{};
        socklen_t peer_len = sizeof(peer);

        int client_fd = accept(fd, reinterpret_cast<sockaddr*>(&peer), &peer_len);

        if (client_fd == -1) {
            if (errno == EINTR || errno == ECONNABORTED) {
                continue;
            }
            perror("accept()");
            break;
        }
        int my_id = session_id;
        session_id++;
        char client_ip[INET_ADDRSTRLEN];

        if (inet_ntop(AF_INET, &peer.sin_addr, client_ip, sizeof(client_ip))) {

            cout << "Client connected: " << client_ip << '\n';

        } else {
            perror("inet_ntop()");
            close(client_fd);
            continue;
        }

        while (true) {
            ssize_t n = recv(client_fd, buffer, sizeof(buffer), 0);

            if (n == -1) {
                if (errno == EINTR) {
                    continue;
                }
                perror("recv()");
                break;
            }

            if (n == 0) {
                cout << "Client disconnected!\n";
                break;
            }

            cout << n << " bytes received!\n";
            string line = "[" + to_string(my_id) + "] " + client_ip + ": ";
            line.append(buffer, n);
            ssize_t a = write(log_fd, line.data(), line.size());
            if (a == -1) {
                perror("write()");
                break;
            }
            if (a != static_cast<ssize_t>(line.size())) {
                cerr << "Incomplete write!\n";
                break;
            }

            if (!send_all(client_fd, buffer, static_cast<size_t>(n))) {
                perror("send()");
                break;
            }
        }

        close(client_fd);
    }

    close(log_fd);
    close(fd);

    return EXIT_FAILURE;
}
