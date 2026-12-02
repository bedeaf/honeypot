#include <arpa/inet.h>
#include <cerrno>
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

// Gerçek bir Ubuntu sunucusundaki OpenSSH'in ilk gönderdiği satır.
// SSH protokolünde sunucu bağlantı açılır açılmaz bunu yollar (RFC 4253, 4.2).
constexpr char SSH_BANNER[] = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n";

// Bağlı bir saldırgan hakkında tuttuğumuz bilgi.
struct Client {
    int id;
    string ip;
};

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

    // Bağlantı tablosu. fds[i] ile clients[i] aynı bağlantıya ait.
    // Index 0 dinleyen soket; client'lar 1'den başlar.
    vector<pollfd> fds;
    vector<Client> clients;
    fds.push_back({fd, POLLIN, 0});
    clients.push_back({-1, ""});

    while (true) {
        // Tek bekleme noktası: herhangi bir soket hazır olana kadar bekle.
        int ready = poll(fds.data(), fds.size(), -1);
        if (ready == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("poll()");
            break;
        }

        // Yeni bağlantı var mı?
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
                    clients.push_back({my_id, client_ip});
                    cout << "[" << my_id << "] connected: " << client_ip << '\n';
                } else {
                    perror("inet_ntop()");
                    close(client_fd);
                }
            }
        }

        // Client'ları sondan başa gez: silme işlemi son elemanı i'nin yerine taşır,
        // o eleman bu turda zaten işlenmiş olur.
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
                cout << "[" << c.id << "] " << n << " bytes received\n";
                string line = "[" + to_string(c.id) + "] " + c.ip + ": ";
                line.append(buffer, n);
                ssize_t a = write(log_fd, line.data(), line.size());
                if (a == -1) {
                    perror("write()");
                    drop = true;
                } else if (a != static_cast<ssize_t>(line.size())) {
                    cerr << "Incomplete write!\n";
                    drop = true;
                } else if (!send_all(client_fd, buffer, static_cast<size_t>(n))) {
                    perror("send()");
                    drop = true;
                }
            }

            if (drop) {
                close(client_fd);
                // Slot'u boşalt: son elemanı buraya taşı, sonu kısalt.
                fds[i] = fds.back();
                clients[i] = clients.back();
                fds.pop_back();
                clients.pop_back();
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
