# libconfine

Fail-closed sandboxing for small Linux (`x86_64`) helper processes, split into two components:

- **`confine`** (Rust crate, `src/`): self-confinement called at the start of `main` in a single-threaded, statically linked helper. Applies rlimits, `NO_NEW_PRIVS`, non-dumpable, Landlock (with a minimum ABI), and a `KILL_PROCESS` seccomp-BPF allowlist, then verifies every layer and exits if anything is missing.
- **`confine_launcher`** (C++ static library, `launcher/`): verifies a strict file-descriptor and credential contract, then launches static or dynamically linked helpers inside empty user, mount, PID, IPC, net, UTS, and cgroup namespaces as a direct child of the caller (`CLONE_PARENT`).

## Usage

In Rust (`confine`), pass a caller-owned `Policy` to `confine::enter(&policy)` first thing in `main`. The crate also provides `confine::checks` (in-box verification), `confine::probe` (forked denial-matrix tests), `confine::bpf::run` (offline filter testing), and `confine::alloc::ExitOnOom`.

In C++ (`confine_launcher`), `add_subdirectory(launcher)`, link `confine_launcher`, and launch via `confine::lnx::launch` (static helpers) or `confine::lnx::launch_dynamic` (dynamic helpers). Every refusal or box failure exits with code `78`.

## Testing

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, launcher, audit
tools/container.sh tools/gate.sh test       # Rust unit tests only
```

## Reference

See [`docs/reference.md`](docs/reference.md) for the full Rust and C++ API table, descriptor contract, kernel/glibc requirements, and security model.

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). The C++ launcher dynamically links `libseccomp` (LGPL-2.1). See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
