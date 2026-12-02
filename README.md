# Honeypot

C++ (CPP) · CMake starter project.

Required tools: python3, cmake, c++, pkg-config, libssh headers
(Void: `xbps-install -S libssh-devel`, Debian/Ubuntu: `apt install libssh-dev`).

## What it does

Listens on `127.0.0.1:2222` as a fake Ubuntu 22.04 OpenSSH server.
Any username and password logs in. The client gets the Ubuntu login
banner (MOTD) and a fake bash prompt that answers a few common
commands (`whoami`, `id`, `uname`, `cd`, `ls`, `cat`, ...). `ssh host cmd`
exec requests work too.

Logins, shell commands and exec requests go to `honeypot.log`.
Host keys (RSA, ECDSA, ed25519) are generated on first run as
`ssh_host_*_key` in the working directory and reused after that.



Neovim: F6 / Space rr runs; Space rb builds; Space rt runs the tests.
Space ri installs the declared project dependencies. Install the SDK/compiler yourself.
Named files in this project are saved before running.

## Commands

### run

```sh
'python3' '.dev/build.py' 'run'
```

### build

```sh
'python3' '.dev/build.py' 'build'
```

Commands run in the project root. Neovim F6 tasks live in `.nvim-project.json`.
Each command is an argument array; steps run in order, each only if the previous one succeeded.
You can add custom tasks or pick `.vscode/tasks.json` tasks with Space ra.
For templates without a test task, pick a test framework and add one.

Space e: files · Space /: project search · F7: terminal · Space bs: save session
