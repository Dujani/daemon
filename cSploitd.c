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

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <pthread.h>
#include <limits.h>
#include <stdlib.h>

#include <csploit/message.h>
#include <csploit/logger.h>
#include <csploit/file_logger.h>

#include "cSploitd.h"
#include "connection.h"
#include "cleanup.h"
#include "handler.h"
#include "reaper.h"
#include "authenticator.h"

int sockfd;
char daemon_base_dir[PATH_MAX];
uid_t daemon_app_uid;
int daemon_app_uid_set;

int daemon_uid_allowed(uid_t uid) {
  return uid == 0 || (daemon_app_uid_set && uid == daemon_app_uid);
}

/*
 * Resolve the installation directory from /proc/self/exe and chdir()
 * into it.  Everything the daemon opens by relative path (socket, log,
 * users, handlers/, tools/) is anchored there; the caller's cwd (which
 * a less privileged process could choose) is never trusted.
 */
static int enter_base_dir(void) {
  ssize_t len;
  char *slash;

  len = readlink("/proc/self/exe", daemon_base_dir,
                 sizeof(daemon_base_dir) - 1);
  if(len < 0 || (size_t) len >= sizeof(daemon_base_dir) - 1) {
    print( FATAL, "readlink /proc/self/exe: %s", strerror(errno) );
    return -1;
  }
  daemon_base_dir[len] = '\0';

  slash = strrchr(daemon_base_dir, '/');
  if(!slash || slash == daemon_base_dir) {
    print( FATAL, "cannot derive base directory from '%s'", daemon_base_dir );
    return -1;
  }
  *slash = '\0';

  if(chdir(daemon_base_dir)) {
    print( FATAL, "chdir '%s': %s", daemon_base_dir, strerror(errno) );
    return -1;
  }
  return 0;
}

/* Create a private (0700, root-owned) subdir of the base dir if missing;
 * refuse symlinks and directories owned by anyone but root/app. */
static int ensure_private_dir(const char *name) {
  struct stat st;

  if(mkdir(name, 0700) && errno != EEXIST) {
    print( FATAL, "mkdir '%s': %s", name, strerror(errno) );
    return -1;
  }
  if(lstat(name, &st) || !S_ISDIR(st.st_mode)) {
    print( FATAL, "'%s' is not a directory", name );
    return -1;
  }
  if(!daemon_uid_allowed(st.st_uid) || (st.st_mode & 0022)) {
    print( FATAL, "'%s' has unsafe owner/mode (uid=%d mode=%o)",
           name, (int) st.st_uid, (unsigned int) (st.st_mode & 0777) );
    return -1;
  }
  return 0;
}

static int parse_app_uid(const char *value) {
  char *end;
  long uid;

  errno = 0;
  uid = strtol(value, &end, 10);
  if(errno || !value[0] || *end || uid <= 0 || uid > 100000000L) {
    print( FATAL, "invalid --app-uid value" );
    return -1;
  }
  daemon_app_uid = (uid_t) uid;
  daemon_app_uid_set = 1;
  return 0;
}

/**
 * @brief delete an old socket
 * @returns 0 if cannot delete it, -1 otherwise.
 */
int remove_old_socket() {
  struct stat s;
  
  if(!lstat(SOCKET_PATH, &s)) {
    // socket already exists
    if(S_ISSOCK(s.st_mode) && daemon_uid_allowed(s.st_uid)) {
      if(unlink(SOCKET_PATH)) {
        print( FATAL, "unlink: %s", strerror(errno) );
        return -1;
      }
    } else {
      print( FATAL, "'%s' is not a socket owned by root/app, remove it manually", SOCKET_PATH );
      return -1;
    }
  }
  
  return 0;
}

/**
 * @brief initialize lists controls
 * @returns 0 on success, -1 on error.
 */
int init_structs() {
  if( control_init(&(connections.control)) ||
      control_init(&(graveyard.control)) )
    return -1;
  return 0;
}

/**
 * @brief destroy lists controls
 */
void destroy_structs() {
  control_destroy(&(connections.control));
  control_destroy(&(graveyard.control));
}

/**
 * @brief stop the main thread by closing the main socket
 */
void stop_daemon() {
  shutdown(sockfd, SHUT_RD);
}

int main(int argc, char **argv) {
  struct sockaddr_un addr;
  pid_t pid, sid;
  int pipefd[2];
  int clfd;
  char deamonize;
  int i;

  deamonize=1;
  daemon_app_uid_set=0;

  for(i=1; i<argc; i++) {
    if(!strcmp(argv[i], "-f")) {
      deamonize=0;
    } else if(!strncmp(argv[i], "--app-uid=", 10)) {
      if(parse_app_uid(argv[i] + 10))
        return EXIT_FAILURE;
    } else if(!strncmp(argv[i], "--uid=", 6)) {
      if(parse_app_uid(argv[i] + 6))
        return EXIT_FAILURE;
    } else if((!strcmp(argv[i], "--app-uid") || !strcmp(argv[i], "--uid")) &&
              i + 1 < argc) {
      if(parse_app_uid(argv[++i]))
        return EXIT_FAILURE;
    } else {
      print( FATAL, "unknown argument '%s' (usage: cSploitd [-f] [--app-uid=<uid>])",
             argv[i] );
      return EXIT_FAILURE;
    }
  }

  /* Everything we create (socket, log, home/, tmp/) starts private.
   * The old code did umask(0) and chmod()ed the socket 0666. */
  umask(0077);

  if(enter_base_dir())
    return EXIT_FAILURE;

  if(ensure_private_dir("home") || ensure_private_dir("tmp"))
    return EXIT_FAILURE;
  
  if(deamonize) {
    if(pipe2(pipefd, O_CLOEXEC)) {
      print( FATAL, "pipe2: %s", strerror(errno) );
      return EXIT_FAILURE;
    }
    
    pid = fork();
    
    if(pid<0) {
      print( FATAL, "fork: %s", strerror(errno) );
      return EXIT_FAILURE;
    } else if(pid) {
      ssize_t notified;
      close(pipefd[1]);
      do {
        notified = read(pipefd[0], &clfd, 1);
      } while(notified < 0 && errno == EINTR);
      close(pipefd[0]);
      if(notified != 1)
        return EXIT_FAILURE;
      return EXIT_SUCCESS;
    }
    close(pipefd[0]);

    if(open_logfile(LOG_PATH)) {
      print( FATAL, "cannot open logfile");
      return EXIT_FAILURE;
    }

    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    /* keep 0/1/2 occupied by /dev/null so sockets and pipes never
     * land on the stdio fds (which would corrupt child dup2 setup) */
    {
      int nullfd = open("/dev/null", O_RDWR);
      if(nullfd >= 0) {
        dup2(nullfd, STDIN_FILENO);
        dup2(nullfd, STDOUT_FILENO);
        dup2(nullfd, STDERR_FILENO);
        if(nullfd > STDERR_FILENO)
          close(nullfd);
      }
    }

    set_logger(file_logger);

    sid = setsid();
    if(sid<0) {
      print( FATAL, "setsid: %s", strerror(errno) );
      return EXIT_FAILURE;
    }
  }
  
  if(init_structs())
    return EXIT_FAILURE;
  
  if(load_handlers())
    return EXIT_FAILURE;
  
  if(load_users())
    return EXIT_FAILURE;
  
  if(remove_old_socket())
    return EXIT_FAILURE;
  
#ifdef SOCK_CLOEXEC
  sockfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
  sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
  if(sockfd >= 0)
    fcntl(sockfd, F_SETFD, FD_CLOEXEC);
#endif
  
  if(sockfd < 0) {
    print( FATAL, "socket: %s", strerror(errno) );
    return EXIT_FAILURE;
  }
  
  if(register_signal_handlers()) {
    close(sockfd);
    return EXIT_FAILURE;
  }
  
  memset(&addr, 0, sizeof(struct sockaddr_un));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path)-1);
  if(bind(sockfd, (struct sockaddr*)&addr, sizeof(addr))) {
    print( FATAL, "bind: %s", strerror(errno) );
    close(sockfd);
    unlink(SOCKET_PATH);
    return EXIT_FAILURE;
  }
  
  /*
   * Socket permissions: 0600, owned by the app uid when one was given
   * (root otherwise).  A root-owned 0600 socket would lock the app out;
   * an app-owned 0600 socket lets exactly the app and root connect, and
   * SO_PEERCRED below is the second, independent check.  Done before
   * listen() so there is no window with looser permissions (umask 0077
   * already makes bind() create it 0700 at most).
   */
  if(chown(SOCKET_PATH, daemon_app_uid_set ? daemon_app_uid : 0, (gid_t) -1) ||
     chmod(SOCKET_PATH, 0600)) {
    print( FATAL, "chown/chmod socket: %s", strerror(errno) );
    close(sockfd);
    unlink(SOCKET_PATH);
    return EXIT_FAILURE;
  }
  {
    struct stat st;
    uid_t want = daemon_app_uid_set ? daemon_app_uid : 0;
    if(stat(SOCKET_PATH, &st) || st.st_uid != want ||
       (st.st_mode & 0777) != 0600) {
      print( FATAL, "socket has unexpected owner/mode" );
      close(sockfd);
      unlink(SOCKET_PATH);
      return EXIT_FAILURE;
    }
  }

  if(listen(sockfd, 16)) {
    print( FATAL, "listen: %s", strerror(errno) );
    close(sockfd);
    unlink(SOCKET_PATH);
    return EXIT_FAILURE;
  }

  if(start_reaper()) {
    close(sockfd);
    unlink(SOCKET_PATH);
    return EXIT_FAILURE;
  }
  
  if(deamonize) {
    if(write(pipefd[1], "!", 1) != 1) {
      print( FATAL, "cannot notify that daemon started" );
      return EXIT_FAILURE;
    }
    close(pipefd[1]);
  }
  
  while(1) {
#if defined(__ANDROID__) && defined(__ANDROID_API__) && __ANDROID_API__ < 21
    clfd = accept(sockfd, NULL, NULL);
    if(clfd >= 0)
      fcntl(clfd, F_SETFD, FD_CLOEXEC);
    if(clfd < 0) {
#else
    if((clfd=accept4(sockfd, NULL, NULL, SOCK_CLOEXEC)) < 0) {
#endif
      if(errno == EINTR)
        continue;
      if(errno == EMFILE || errno == ENFILE || errno == ECONNABORTED) {
        print( WARNING, "accept: %s", strerror(errno) );
        sleep(1);
        continue;
      }
      if(errno == EINVAL) {
#ifndef NDEBUG
        print( DEBUG, "socket closed" );
#endif
      }
      print( ERROR, "accept: %s", strerror(errno) );
      break;
    }
    
    {
      /* Only root or the app uid that launched us may even speak the
       * protocol; everyone else is dropped before any message is read.
       * This is independent of socket permissions and of the HMAC
       * authentication that follows. */
      struct ucred cred;
      socklen_t cred_len = sizeof(cred);
      cred.uid = (uid_t) -1;

      if(getsockopt(clfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) ||
         cred_len != sizeof(cred) || !daemon_uid_allowed(cred.uid)) {
        print( WARNING, "rejected connection from uid=%d",
               (int) cred.uid );
        close(clfd);
        continue;
      }

      if(serve_new_client(clfd, cred.uid)) {
        print( WARNING, "cannot serve new connection" );
        close(clfd);
      }
    }
  }
  
  unlink(SOCKET_PATH);
  
  close_connections();
  
  stop_reaper();
  
  destroy_structs();
  
  unload_users();
  unload_handlers();
  
  return EXIT_SUCCESS;
}
