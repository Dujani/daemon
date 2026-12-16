[![Build Status](https://travis-ci.org/cSploit/daemon.svg)](https://travis-ci.org/cSploit/daemon)
cSploitd
======

a simple command dispatcher.

what it does
---------------
cSploitd receive your command requests, start them as children and report to you their output and exit code.
it allow you to send data to a child stdin.
a cool feature that cSploitd has it's the handlers.
handlers are plugins that pre-parse programs stdin and stdout.
for example we can parse the output of nmap in search of useful infos and send them alone,
saving thousands of bytes.


how it work
-------------

cSploitd has 6 kind of threads:

  - main: listen for new connection on the main socket.
  - connection reader: read messages from a connected client.
  - connection worker: process received messages.
  - connection writer: send messages to clients.
  - child: read process stdout, stderr and exit code.
  - reaper: join every thread found in the graveyard.

`main`, `reaper` are unique, only on thread of this kind is running.
on the other hand we have:
  - three `connection *` thread for every connected client.
  - one `child` thread for every running process.

security model (fase 2)
---------------

cSploitd runs as root, so every layer fails closed:

* **Launch**: Java starts it through `start_daemon.sh --app-uid=<uid>`
  (`Process.myUid()`; the uid is not a secret, so argv is a safe channel
  and cannot go stale like a config file). The daemon derives its base
  directory from `/proc/self/exe`, `chdir`s there and anchors the socket,
  log, `users`, `handlers/` and `tools/` under it — never the caller's cwd.
* **Socket**: `umask(0077)`; the socket is `chown`ed to the app uid and
  `chmod`ed `0600` before `listen()` (root-owned `0600` if no
  `--app-uid`, which locks the app out on purpose). On `accept`, the
  peer uid from `SO_PEERCRED` must be 0 or the app uid; anything else is
  dropped before any message is read.
* **Authentication** (challenge-response, see `auth_protocol.h`): the
  client sends `AUTH` with only the username, the daemon replies
  `AUTH_CHALLENGE` with a fresh 32-byte random nonce (single use, bound
  to the connection, 30 s TTL), and the client answers `AUTH_RESPONSE`
  with `HMAC-SHA256(secret, "cSploitd-auth-v2" || 0 || username || 0 ||
  nonce)`. The secret is per-installation: Java generates 32 random
  bytes, writes `android:<64 hex>` to the `users` file in the base dir
  (mode `0600`, owner root/app, no symlink — otherwise the daemon
  refuses to start) and passes the same hex to the JNI `Login()`. The
  secret and any replayable hash never cross the socket; the old
  `android:DEADBEEF` login is rejected.
* **Handlers**: only `<base>/handlers/*.so` with names matching
  `^[a-z0-9][a-z0-9_-]*\.so$`, owned by root/app, not group/world
  writable, no symlinks. `raw`/`blind` must declare `argv0 == NULL`;
  other handlers declare a fixed relative `argv0`.
* **Commands**: `raw`/`blind` are restricted to an allowlist of absolute
  programs the app actually uses — `iptables ip du test mount rm which
  touch chmod sysctl` from fixed system dirs, plus `gem bundle ruby`
  from the validated client `PATH`. There is no `sh`: no arbitrary root
  shell through the protocol. Other handlers run their fixed program
  under the base dir (or a bare name like `msfrpcd` from the validated
  `PATH`). Children get a sanitized environment built from scratch
  (fixed `PATH`, own `HOME`/`TMPDIR`; from the client only validated
  `PATH`/`HOME`/`RUBYLIB` — `LD_*` is rejected), a fixed cwd, `umask
  0027`, and no inherited fds beyond stdio (`FD_CLOEXEC` everywhere).

Residual risk: an authenticated app client is still root-equivalent by
design (iptables/mount/rm/gem are powerful); the layers above protect
against other apps and against a leaked/captured login, not against the
app itself.
