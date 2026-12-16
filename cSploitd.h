/* cSploit - a simple penetration testing suite
 * Copyright (C) 2014  Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 * 
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 * 
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef DSPLOITD_H
#define DSPLOITD_H

#include <limits.h>
#include <sys/types.h>

/// path of the socket (relative to daemon_base_dir)
#define SOCKET_PATH "cSploitd.sock"

/// path to logfile (relative to daemon_base_dir)
#define LOG_PATH "cSploitd.log"

void stop_daemon(void);

/*
 * Installation base directory: dirname of /proc/self/exe, resolved at
 * startup.  The daemon chdir()s there and every relative path it uses
 * (socket, log, "users", "handlers/", handler "tools/..." programs and
 * workdirs) is anchored under it, never under the caller's cwd.
 */
extern char daemon_base_dir[PATH_MAX];

/*
 * Uid of the Android app that owns this installation, passed by Java at
 * launch time:  start_daemon.sh --app-uid=<Process.myUid()>
 * (the script forwards "$@" to cSploitd; --uid is accepted as alias).
 * The uid is not a secret, so argv is a safe channel for it, and tying
 * it to the launch avoids a stale/writable config file deciding who may
 * talk to a root daemon.  When set:
 *   - the socket is chown()ed to this uid and chmod()ed 0600, so only
 *     the app (and root) can even open it;
 *   - SO_PEERCRED must report uid 0 or this uid, anything else is
 *     dropped before any message is read;
 *   - "users" and handler .so files may be owned by root or this uid.
 * When not set, only uid 0 is accepted and the socket stays root:0600
 * (fail closed: the app must pass its uid, see README).
 */
extern uid_t daemon_app_uid;
extern int daemon_app_uid_set;

/* 1 if uid is root or the configured app uid. */
int daemon_uid_allowed(uid_t uid);

#endif
