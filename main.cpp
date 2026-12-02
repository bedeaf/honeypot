#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

using namespace std;

constexpr char SSH_BANNER[] = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n";

constexpr auto IDLE_TIMEOUT = chrono::seconds(30);

constexpr int POLL_TICK_MS = 1000;

using Clock = chrono::steady_clock;

struct Client {
    int id;
    string ip;
    Clock::time_point last_active;
};

string escape_bytes(const char* data, size_t len) {
    static const char HEX[] = "0123456789abcdef";
    string out;
    out.reserve(len);

    for (size_t i = 0; i < len; i++) {
        unsigned char b = static_cast<unsigned char>(data[i]);

        if (b == '\\') {
            out += "\\\\";
        } else if (b >= 0x20 && b <= 0x7e) {
            out += static_cast<char>(b);
        } else {
            out += "\\x";
            out += HEX[b >> 4];
            out += HEX[b & 0xf];
        }
    }
    return out;
}

bool send_all(int fd, const char* data, size_t len) {
    while (len > 0) {
        ssize_t s = send(fd, data, len, MSG_NOSIGNAL);

        if (s == -1) {
            if (errno == EINTR) {
                continue;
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

    vector<pollfd> fds;
    vector<Client> clients;
    fds.push_back({fd, POLLIN, 0});
    clients.push_back({-1, "", Clock::now()});

    auto drop_client = [&](size_t i) {
        close(fds[i].fd);
        fds[i] = fds.back();
        clients[i] = clients.back();
        fds.pop_back();
        clients.pop_back();
    };

    while (true) {
        int ready = poll(fds.data(), fds.size(), POLL_TICK_MS);
        if (ready == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("poll()");
            break;
        }

        if (fds[0].revents & POLLIN) {
            sockaddr_in peer{};
            socklen_t peer_len = sizeof(peer);
            int client_fd = accept(fd, reinterpret_cast<sockaddr*>(&peer), &peer_len);

            if (client_fd == -1) {
                if (errno != EINTR && errno != ECONNABORTED) {
                    perror("accept()");
                }
            } else {
                char client_ip[INET_ADDRSTRLEN];
                if (!send_all(client_fd, SSH_BANNER, sizeof(SSH_BANNER) - 1)) {
                    perror("send() banner");
                    close(client_fd);
                } else if (inet_ntop(AF_INET, &peer.sin_addr, client_ip, sizeof(client_ip))) {
                    int my_id = session_id;
                    session_id++;
                    fds.push_back({client_fd, POLLIN, 0});
                    clients.push_back({my_id, client_ip, Clock::now()});
                    cout << "[" << my_id << "] connected: " << client_ip << '\n';
                } else {
                    perror("inet_ntop()");
                    close(client_fd);
                }
            }
        }

        for (size_t i = fds.size() - 1; i >= 1; i--) {
            if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                continue;
            }

            int client_fd = fds[i].fd;
            Client& c = clients[i];
            bool drop = false;

            ssize_t n = recv(client_fd, buffer, sizeof(buffer), 0);

            if (n == -1) {
                if (errno != EINTR) {
                    perror("recv()");
                    drop = true;
                }
            } else if (n == 0) {
                cout << "[" << c.id << "] disconnected\n";
                drop = true;
            } else {
                c.last_active = Clock::now();
                cout << "[" << c.id << "] " << n << " bytes received\n";
                string line = "[" + to_string(c.id) + "] " + c.ip + ": ";
                line += escape_bytes(buffer, static_cast<size_t>(n));
                line += '\n';
                ssize_t a = write(log_fd, line.data(), line.size());
                if (a == -1) {
                    perror("write()");
                    drop = true;
                } else if (a != static_cast<ssize_t>(line.size())) {
                    cerr << "Incomplete write!\n";
                    drop = true;
                }
            }

            if (drop) {
                drop_client(i);
            }
        }

        auto now = Clock::now();
        for (size_t i = fds.size() - 1; i >= 1; i--) {
            if (now - clients[i].last_active >= IDLE_TIMEOUT) {
                cout << "[" << clients[i].id << "] idle timeout\n";
                drop_client(i);
            }
        }
    }

    for (size_t i = 1; i < fds.size(); i++) {
        close(fds[i].fd);
    }
    close(log_fd);
    close(fd);

    return EXIT_FAILURE;
}
