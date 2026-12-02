#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <libssh/callbacks.h>
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace std;

constexpr char BIND_ADDR[] = "127.0.0.1";
constexpr int BIND_PORT = 2222;
constexpr char SSH_VERSION[] = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10";
constexpr char HOSTNAME[] = "web-prod-02";
constexpr char KERNEL_RELEASE[] = "5.15.0-105-generic";
constexpr char KERNEL_VERSION[] = "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024";

constexpr long HANDSHAKE_TIMEOUT_S = 30;
constexpr auto SHELL_IDLE_TIMEOUT = chrono::minutes(10);
constexpr int READ_TICK_MS = 1000;
constexpr auto CLOSE_GRACE = chrono::seconds(2);
constexpr int MAX_SESSIONS = 64;
constexpr size_t MAX_LINE = 4096;

using Clock = chrono::steady_clock;

struct HostKey {
    ssh_keytypes_e type;
    const char* path;
};

constexpr HostKey HOST_KEYS[] = {
    {SSH_KEYTYPE_RSA, "ssh_host_rsa_key"},
    {SSH_KEYTYPE_ECDSA_P256, "ssh_host_ecdsa_key"},
    {SSH_KEYTYPE_ED25519, "ssh_host_ed25519_key"},
};

mutex console_mutex;
int log_fd = -1;
atomic<int> active_sessions{0};

struct Session {
    int id;
    string ip;
    string user;
    string home;
    string cwd;
    bool pty = false;
    bool authenticated = false;
    ssh_channel chan = nullptr;
    ssh_channel_callbacks_struct channel_callbacks{};
    enum { WAITING, SHELL, EXEC } mode = WAITING;
    string command;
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

string escape(const string& s) { return escape_bytes(s.data(), s.size()); }

void console(const string& line) {
    lock_guard<mutex> lock(console_mutex);
    cout << line << '\n' << flush;
}

void record(const Session& s, const string& event) {
    string line = "[" + to_string(s.id) + "] " + s.ip + ": " + event;
    console(line);
    line += '\n';
    ssize_t written = write(log_fd, line.data(), line.size());
    if (written != static_cast<ssize_t>(line.size())) {
        console("log write failed");
    }
}

string format_time(time_t t, const char* fmt) {
    tm parts{};
    gmtime_r(&t, &parts);
    char buf[64];
    size_t n = strftime(buf, sizeof(buf), fmt, &parts);
    return string(buf, n);
}

string motd() {
    time_t now = time(nullptr);
    string out;
    out += "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux ";
    out += KERNEL_RELEASE;
    out += " x86_64)\n"
           "\n"
           " * Documentation:  https://help.ubuntu.com\n"
           " * Management:     https://landscape.canonical.com\n"
           " * Support:        https://ubuntu.com/pro\n"
           "\n"
           "  System information as of ";
    out += format_time(now, "%a %b %e %H:%M:%S UTC %Y");
    out += "\n"
           "\n"
           "  System load:  0.08               Processes:             121\n"
           "  Usage of /:   23.4% of 38.58GB   Users logged in:       0\n"
           "  Memory usage: 17%                IPv4 address for eth0: 10.0.0.12\n"
           "  Swap usage:   0%\n"
           "\n"
           "\n"
           "Expanded Security Maintenance for Applications is not enabled.\n"
           "\n"
           "0 updates can be applied immediately.\n"
           "\n"
           "Enable ESM Apps to receive additional future security updates.\n"
           "See https://ubuntu.com/esm or run: sudo pro status\n"
           "\n"
           "\n"
           "Last login: ";
    out += format_time(now - 2 * 86400 - 3 * 3600 - 17 * 60, "%a %b %e %H:%M:%S %Y");
    out += " from 10.0.0.5\n";
    return out;
}

string to_crlf(const string& s) {
    string out;
    out.reserve(s.size() + s.size() / 16);
    for (char c : s) {
        if (c == '\n') {
            out += '\r';
        }
        out += c;
    }
    return out;
}

vector<string> tokenize(const string& line) {
    vector<string> words;
    string cur;
    bool in_word = false;
    char quote = 0;

    for (char c : line) {
        if (quote) {
            if (c == quote) {
                quote = 0;
            } else {
                cur += c;
            }
        } else if (c == '\'' || c == '"') {
            quote = c;
            in_word = true;
        } else if (c == ' ' || c == '\t') {
            if (in_word) {
                words.push_back(cur);
                cur.clear();
                in_word = false;
            }
        } else {
            cur += c;
            in_word = true;
        }
    }
    if (in_word) {
        words.push_back(cur);
    }
    return words;
}

vector<string> split_commands(const string& line) {
    vector<string> parts;
    string cur;
    for (size_t i = 0; i < line.size(); i++) {
        if (line[i] == ';') {
            parts.push_back(cur);
            cur.clear();
        } else if (line.compare(i, 2, "&&") == 0) {
            parts.push_back(cur);
            cur.clear();
            i++;
        } else {
            cur += line[i];
        }
    }
    parts.push_back(cur);
    return parts;
}

string resolve_path(const Session& s, const string& arg) {
    string path;
    if (arg.empty() || arg == "~") {
        return s.home;
    }
    if (arg.rfind("~/", 0) == 0) {
        path = s.home + arg.substr(1);
    } else if (arg[0] == '/') {
        path = arg;
    } else {
        path = (s.cwd == "/" ? "" : s.cwd) + "/" + arg;
    }

    vector<string> stack;
    size_t pos = 0;
    while (pos <= path.size()) {
        size_t next = path.find('/', pos);
        if (next == string::npos) {
            next = path.size();
        }
        string part = path.substr(pos, next - pos);
        if (part == "..") {
            if (!stack.empty()) {
                stack.pop_back();
            }
        } else if (!part.empty() && part != ".") {
            stack.push_back(part);
        }
        pos = next + 1;
    }

    string out;
    for (const string& part : stack) {
        out += "/" + part;
    }
    return out.empty() ? "/" : out;
}

string display_cwd(const Session& s) {
    if (s.cwd == s.home) {
        return "~";
    }
    if (s.cwd.rfind(s.home + "/", 0) == 0) {
        return "~" + s.cwd.substr(s.home.size());
    }
    return s.cwd;
}

string prompt(const Session& s) {
    return s.user + "@" + HOSTNAME + ":" + display_cwd(s) + (s.user == "root" ? "# " : "$ ");
}

string fake_file(const string& path) {
    if (path == "/etc/hostname") {
        return string(HOSTNAME) + "\n";
    }
    if (path == "/etc/issue") {
        return "Ubuntu 22.04.4 LTS \\n \\l\n\n";
    }
    if (path == "/etc/os-release") {
        return "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n"
               "NAME=\"Ubuntu\"\n"
               "VERSION_ID=\"22.04\"\n"
               "VERSION=\"22.04.4 LTS (Jammy Jellyfish)\"\n"
               "VERSION_CODENAME=jammy\n"
               "ID=ubuntu\n"
               "ID_LIKE=debian\n"
               "HOME_URL=\"https://www.ubuntu.com/\"\n"
               "SUPPORT_URL=\"https://help.ubuntu.com/\"\n"
               "BUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\n"
               "PRIVACY_POLICY_URL=\"https://www.ubuntu.com/legal/terms-and-policies/"
               "privacy-policy\"\n"
               "UBUNTU_CODENAME=jammy\n";
    }
    if (path == "/proc/version") {
        return string("Linux version ") + KERNEL_RELEASE +
               " (buildd@lcy02-amd64-007) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld "
               "(GNU Binutils for Ubuntu) 2.38) " +
               KERNEL_VERSION + "\n";
    }
    if (path == "/etc/passwd") {
        return "root:x:0:0:root:/root:/bin/bash\n"
               "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
               "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
               "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
               "sync:x:4:65534:sync:/bin:/bin/sync\n"
               "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
               "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
               "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:"
               "/usr/sbin/nologin\n"
               "sshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n"
               "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n";
    }
    return "";
}

struct Result {
    string output;
    int status = 0;
    bool logout = false;
};

Result run_simple(Session& s, const vector<string>& argv) {
    Result r;
    const string& cmd = argv[0];

    if (cmd == "exit" || cmd == "logout") {
        r.logout = true;
    } else if (cmd == "whoami") {
        r.output = s.user + "\n";
    } else if (cmd == "id") {
        if (s.user == "root") {
            r.output = "uid=0(root) gid=0(root) groups=0(root)\n";
        } else {
            r.output = "uid=1000(" + s.user + ") gid=1000(" + s.user + ") groups=1000(" + s.user +
                       "),4(adm),27(sudo)\n";
        }
    } else if (cmd == "pwd") {
        r.output = s.cwd + "\n";
    } else if (cmd == "hostname") {
        r.output = string(HOSTNAME) + "\n";
    } else if (cmd == "uname") {
        string flag = argv.size() > 1 ? argv[1] : "";
        if (flag == "-a") {
            r.output = string("Linux ") + HOSTNAME + " " + KERNEL_RELEASE + " " + KERNEL_VERSION +
                       " x86_64 x86_64 x86_64 GNU/Linux\n";
        } else if (flag == "-r") {
            r.output = string(KERNEL_RELEASE) + "\n";
        } else if (flag == "-m" || flag == "-p" || flag == "-i") {
            r.output = "x86_64\n";
        } else if (flag == "-n") {
            r.output = string(HOSTNAME) + "\n";
        } else {
            r.output = "Linux\n";
        }
    } else if (cmd == "uptime") {
        r.output = format_time(time(nullptr), " %H:%M:%S") +
                   " up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n";
    } else if (cmd == "cd") {
        s.cwd = resolve_path(s, argv.size() > 1 ? argv[1] : "");
    } else if (cmd == "ls") {
        string target = s.cwd;
        for (size_t i = 1; i < argv.size(); i++) {
            if (argv[i][0] != '-') {
                target = resolve_path(s, argv[i]);
            }
        }
        if (target == "/") {
            r.output =
                "bin   dev  home  lib32  libx32      media  opt   root  sbin  srv       sys  "
                "usr\nboot  etc  lib   lib64  lost+found  mnt    proc  run   snap  "
                "swapfile  tmp  var\n";
        }
    } else if (cmd == "echo") {
        for (size_t i = 1; i < argv.size(); i++) {
            r.output += (i > 1 ? " " : "") + argv[i];
        }
        r.output += "\n";
    } else if (cmd == "cat") {
        for (size_t i = 1; i < argv.size(); i++) {
            string path = resolve_path(s, argv[i]);
            string content = fake_file(path);
            if (content.empty()) {
                r.output += "cat: " + argv[i] + ": No such file or directory\n";
                r.status = 1;
            } else {
                r.output += content;
            }
        }
    } else if (cmd == "clear") {
        r.output = "\x1b[H\x1b[2J\x1b[3J";
    } else if (cmd == "true" || cmd == ":") {
    } else if (cmd == "false") {
        r.status = 1;
    } else {
        r.output = cmd + ": command not found\n";
        r.status = 127;
    }
    return r;
}

Result run_line(Session& s, const string& line) {
    Result total;
    for (const string& part : split_commands(line)) {
        vector<string> argv = tokenize(part);
        if (argv.empty()) {
            continue;
        }
        Result r = run_simple(s, argv);
        total.output += r.output;
        total.status = r.status;
        if (r.logout) {
            total.logout = true;
            break;
        }
    }
    return total;
}

bool send_text(ssh_channel chan, const string& text) {
    if (text.empty()) {
        return true;
    }
    return ssh_channel_write(chan, text.data(), static_cast<uint32_t>(text.size())) != SSH_ERROR;
}

void run_shell(Session& s, ssh_channel chan) {
    string out = s.pty ? to_crlf(motd()) + prompt(s) : "";
    if (!send_text(chan, out)) {
        return;
    }

    char buf[1024];
    string line;
    int escape_state = 0;
    auto last_active = Clock::now();

    while (ssh_channel_is_open(chan) && !ssh_channel_is_eof(chan)) {
        int n = ssh_channel_read_timeout(chan, buf, sizeof(buf), 0, READ_TICK_MS);
        if (n == SSH_ERROR) {
            break;
        }
        if (n == 0) {
            if (Clock::now() - last_active >= SHELL_IDLE_TIMEOUT) {
                record(s, "idle timeout");
                send_text(chan, s.pty ? "\r\ntimed out waiting for input: auto-logout\r\n" : "");
                return;
            }
            continue;
        }
        last_active = Clock::now();

        string reply;
        for (int i = 0; i < n; i++) {
            unsigned char c = static_cast<unsigned char>(buf[i]);

            if (escape_state == 1) {
                escape_state = (c == '[' || c == 'O') ? 2 : 0;
                continue;
            }
            if (escape_state == 2) {
                if (c >= 0x40 && c <= 0x7e) {
                    escape_state = 0;
                }
                continue;
            }

            if (c == '\r' || c == '\n') {
                if (!s.pty && c == '\r') {
                    continue;
                }
                if (s.pty) {
                    reply += "\r\n";
                }
                if (!line.empty()) {
                    record(s, "cmd: " + escape(line));
                }
                Result r = run_line(s, line);
                line.clear();
                reply += s.pty ? to_crlf(r.output) : r.output;
                if (r.logout) {
                    send_text(chan, reply + (s.pty ? "logout\r\n" : ""));
                    return;
                }
                if (s.pty) {
                    reply += prompt(s);
                }
            } else if (!s.pty) {
                if (line.size() < MAX_LINE) {
                    line += static_cast<char>(c);
                }
            } else if (c == 0x1b) {
                escape_state = 1;
            } else if (c == 0x7f || c == 0x08) {
                if (!line.empty()) {
                    line.pop_back();
                    reply += "\b \b";
                }
            } else if (c == 0x03) {
                reply += "^C\r\n" + prompt(s);
                line.clear();
            } else if (c == 0x04) {
                if (line.empty()) {
                    send_text(chan, reply + "logout\r\n");
                    return;
                }
            } else if (c == 0x15) {
                reply += string(line.size(), '\b') + string(line.size(), ' ') +
                         string(line.size(), '\b');
                line.clear();
            } else if (c == 0x0c) {
                reply += "\x1b[H\x1b[2J" + prompt(s) + line;
            } else if (c >= 0x20 && c <= 0x7e) {
                if (line.size() < MAX_LINE) {
                    line += static_cast<char>(c);
                    reply += static_cast<char>(c);
                }
            }
        }
        if (!send_text(chan, reply)) {
            return;
        }
    }
}

void run_exec(Session& s, ssh_channel chan, const string& command) {
    record(s, "exec: " + escape(command));
    Result r = run_line(s, command);
    send_text(chan, r.output);
    ssh_channel_request_send_exit_status(chan, r.status);
}

int on_password(ssh_session, const char* user, const char* pass, void* userdata) {
    Session& s = *static_cast<Session*>(userdata);
    s.user = user ? user : "";
    s.home = s.user == "root" ? "/root" : "/home/" + s.user;
    s.cwd = s.home;
    s.authenticated = true;
    record(s, "login " + escape(s.user) + ":" + escape(pass ? pass : ""));
    return SSH_AUTH_SUCCESS;
}

int on_pty(ssh_session, ssh_channel, const char*, int, int, int, int, void* userdata) {
    static_cast<Session*>(userdata)->pty = true;
    return SSH_OK;
}

int on_window_change(ssh_session, ssh_channel, int, int, int, int, void*) { return SSH_OK; }

int on_env(ssh_session, ssh_channel, const char*, const char*, void*) { return SSH_OK; }

int on_shell(ssh_session, ssh_channel, void* userdata) {
    Session& s = *static_cast<Session*>(userdata);
    if (s.mode != Session::WAITING) {
        return SSH_ERROR;
    }
    s.mode = Session::SHELL;
    return SSH_OK;
}

int on_exec(ssh_session, ssh_channel, const char* command, void* userdata) {
    Session& s = *static_cast<Session*>(userdata);
    if (s.mode != Session::WAITING) {
        return SSH_ERROR;
    }
    s.command = command ? command : "";
    s.mode = Session::EXEC;
    return SSH_OK;
}

ssh_channel on_channel_open(ssh_session session, void* userdata) {
    Session& s = *static_cast<Session*>(userdata);
    if (!s.authenticated || s.chan) {
        return nullptr;
    }
    s.chan = ssh_channel_new(session);
    if (s.chan == nullptr) {
        return nullptr;
    }

    ssh_channel_callbacks_struct& cb = s.channel_callbacks;
    cb.userdata = &s;
    cb.channel_pty_request_function = on_pty;
    cb.channel_pty_window_change_function = on_window_change;
    cb.channel_env_request_function = on_env;
    cb.channel_shell_request_function = on_shell;
    cb.channel_exec_request_function = on_exec;
    ssh_callbacks_init(&cb);
    ssh_set_channel_callbacks(s.chan, &cb);
    return s.chan;
}

void wait_for_client_close(ssh_session session) {
    ssh_event event = ssh_event_new();
    ssh_event_add_session(event, session);
    auto deadline = Clock::now() + CLOSE_GRACE;
    while (ssh_is_connected(session) && Clock::now() < deadline) {
        if (ssh_event_dopoll(event, 100) == SSH_ERROR) {
            break;
        }
    }
    ssh_event_remove_session(event, session);
    ssh_event_free(event);
}

void serve_session(Session& s, ssh_session session) {
    ssh_event event = ssh_event_new();
    ssh_event_add_session(event, session);

    auto deadline = Clock::now() + chrono::seconds(HANDSHAKE_TIMEOUT_S);
    while (s.mode == Session::WAITING) {
        if (ssh_event_dopoll(event, READ_TICK_MS) == SSH_ERROR || !ssh_is_connected(session)) {
            break;
        }
        if (Clock::now() >= deadline) {
            record(s, "timed out before shell");
            break;
        }
    }
    ssh_event_remove_session(event, session);
    ssh_event_free(event);

    if (!s.authenticated) {
        record(s, "closed before login");
    } else if (s.mode == Session::SHELL) {
        record(s, string("shell") + (s.pty ? " (pty)" : ""));
        run_shell(s, s.chan);
        ssh_channel_request_send_exit_status(s.chan, 0);
    } else if (s.mode == Session::EXEC) {
        run_exec(s, s.chan, s.command);
    }

    if (s.chan) {
        ssh_channel_send_eof(s.chan);
        ssh_channel_close(s.chan);
        wait_for_client_close(session);
        ssh_channel_free(s.chan);
        s.chan = nullptr;
    }
}

string peer_ip(ssh_session session) {
    sockaddr_in peer{};
    socklen_t len = sizeof(peer);
    char ip[INET_ADDRSTRLEN] = "?";
    if (getpeername(ssh_get_fd(session), reinterpret_cast<sockaddr*>(&peer), &len) == 0) {
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
    }
    return ip;
}

void handle_client(ssh_session session, int id) {
    Session s{};
    s.id = id;
    s.ip = peer_ip(session);
    record(s, "connected");

    long timeout = HANDSHAKE_TIMEOUT_S;
    ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);

    ssh_server_callbacks_struct callbacks{};
    callbacks.userdata = &s;
    callbacks.auth_password_function = on_password;
    callbacks.channel_open_request_session_function = on_channel_open;
    ssh_callbacks_init(&callbacks);
    ssh_set_server_callbacks(session, &callbacks);
    ssh_set_auth_methods(session, SSH_AUTH_METHOD_PUBLICKEY | SSH_AUTH_METHOD_PASSWORD);

    if (ssh_handle_key_exchange(session) != SSH_OK) {
        string err = ssh_get_error(session);
        record(s, "key exchange failed: " + (err.empty() ? string("timeout") : escape(err)));
    } else {
        serve_session(s, session);
    }

    record(s, "disconnected");
    ssh_disconnect(session);
    ssh_free(session);
    active_sessions--;
}

bool ensure_host_key(const HostKey& hk) {
    if (access(hk.path, R_OK) == 0) {
        return true;
    }

    ssh_key key = nullptr;
    if (ssh_pki_generate_key(hk.type, nullptr, &key) != SSH_OK) {
        cerr << "host key generation failed: " << hk.path << '\n';
        return false;
    }
    mode_t old_mask = umask(077);
    int rc = ssh_pki_export_privkey_file(key, nullptr, nullptr, nullptr, hk.path);
    umask(old_mask);
    ssh_key_free(key);
    if (rc != SSH_OK) {
        cerr << "host key write failed: " << hk.path << '\n';
        return false;
    }
    cout << "Generated host key " << hk.path << '\n';
    return true;
}

int main() {
    if (ssh_init() != SSH_OK) {
        cerr << "ssh_init() failed\n";
        return EXIT_FAILURE;
    }

    log_fd = open("honeypot.log", O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (log_fd == -1) {
        perror("open()");
        return EXIT_FAILURE;
    }

    for (const HostKey& hk : HOST_KEYS) {
        if (!ensure_host_key(hk)) {
            return EXIT_FAILURE;
        }
    }

    ssh_bind bind = ssh_bind_new();
    int port = BIND_PORT;
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDADDR, BIND_ADDR);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT, &port);
    for (const HostKey& hk : HOST_KEYS) {
        ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HOSTKEY, hk.path);
    }
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BANNER, SSH_VERSION);

    if (ssh_bind_listen(bind) != SSH_OK) {
        cerr << "listen failed: " << ssh_get_error(bind) << '\n';
        ssh_bind_free(bind);
        return EXIT_FAILURE;
    }

    cout << "Listening on " << BIND_ADDR << ":" << BIND_PORT << '\n' << flush;

    int next_id = 0;
    while (true) {
        ssh_session session = ssh_new();
        if (session == nullptr) {
            cerr << "ssh_new() failed\n";
            break;
        }
        if (ssh_bind_accept(bind, session) != SSH_OK) {
            console(string("accept failed: ") + ssh_get_error(bind));
            ssh_free(session);
            continue;
        }
        if (active_sessions >= MAX_SESSIONS) {
            ssh_disconnect(session);
            ssh_free(session);
            continue;
        }
        active_sessions++;
        thread(handle_client, session, next_id++).detach();
    }

    ssh_bind_free(bind);
    close(log_fd);
    ssh_finalize();
    return EXIT_FAILURE;
}
