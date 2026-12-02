# Honeypot

C++ (CPP) · CMake starter project.

Required tools: python3, cmake, c++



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
