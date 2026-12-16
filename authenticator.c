/* cSploit - a simple penetration testing suite
 * Copyright (C) 2014  Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Authentication protocol v2 (see auth_protocol.h): challenge-response
 * with HMAC-SHA256.  The per-installation secret never crosses the
 * socket and no replayable hash is accepted any more (the old
 * "android:DEADBEEF" login is gone).
 *
 * The "users" file lives in the daemon base directory and is written by
 * the app before starting the daemon, one user per line:
 *     android:<64 hex chars>     (32-byte secret, hex encoded)
 * A bare "<64 hex chars>" line is also accepted and means user
 * "android".  The file must be a regular file (no symlink), owned by
 * root or the app uid (--app-uid) and mode 0600 or stricter; anything
 * else makes the daemon refuse to start (fail closed).
 */

#define _GNU_SOURCE
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>

#include <csploit/logger.h>
#include <csploit/list.h>
#include <csploit/control.h>
#include <csploit/message.h>
#include <csploit/control_messages.h>
#include <csploit/sequence.h>
#include <csploit/str_array.h>

#include "connection.h"
#include "controller.h"
#include "cSploitd.h"
#include "sha256.h"

#include "authenticator.h"

/// seconds to freeze the connection if authentication fails
#define AUTH_FAIL_DELAY 3

/// max authentication attempts per connection
#define AUTH_MAX_ATTEMPTS 5

/// path to file containing logins (relative to daemon base directory)
#define USERS_FILE "users"

/// refuse absurd users files
#define USERS_FILE_MAX 4096

list users;

static int hex_value(char c) {
  if(c >= '0' && c <= '9') return c - '0';
  if(c >= 'a' && c <= 'f') return c - 'a' + 10;
  if(c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int username_valid(const char *user, size_t len) {
  size_t i;
  if(!len || len > AUTH_USERNAME_MAX)
    return 0;
  for(i = 0; i < len; i++) {
    char c = user[i];
    if(!(islower((unsigned char) c) || isdigit((unsigned char) c) ||
         c == '_' || c == '-'))
      return 0;
  }
  return 1;
}

/**
 * @brief load a user from a line
 * @param line the line to parse (modified, zeroed by the caller)
 * @returns 0 on success, -1 on error.
 *
 * Expected formats: "username:<64 hex>" or a bare "<64 hex>"
 * (username defaults to "android").
 */
static int load_user(char *line) {
  char *colon, *hex, *user;
  size_t user_len, i;
  login *l, *existing;

  colon = strchr(line, ':');
  if(colon) {
    *colon = '\0';
    user = line;
    hex = colon + 1;
  } else {
    user = "android";
    hex = line;
  }
  user_len = strlen(user);

  if(!username_valid(user, user_len)) {
    print( ERROR, "invalid username in users file" );
    return -1;
  }
  if(strlen(hex) != AUTH_SECRET_HEX_LEN) {
    print( ERROR, "secret for user '%s' is not %d hex chars",
           user, AUTH_SECRET_HEX_LEN );
    return -1;
  }
  for(existing = (login *) users.head; existing;
      existing = (login *) existing->next) {
    if(existing->user_len == user_len &&
       !memcmp(existing->user, user, user_len)) {
      print( ERROR, "duplicate user '%s' in users file", user );
      return -1;
    }
  }

  l = malloc(sizeof(login));
  if(!l) {
    print( ERROR, "malloc: %s", strerror(errno) );
    return -1;
  }
  memset(l, 0, sizeof(login));

  for(i = 0; i < AUTH_SECRET_LEN; i++) {
    int hi = hex_value(hex[2 * i]);
    int lo = hex_value(hex[2 * i + 1]);
    if(hi < 0 || lo < 0) {
      print( ERROR, "secret for user '%s' is not hex", user );
      csploit_secure_zero(l, sizeof(login));
      free(l);
      return -1;
    }
    l->secret[i] = (unsigned char) ((hi << 4) | lo);
  }

  l->user = strdup(user);
  if(!l->user) {
    print( ERROR, "strdup: %s", strerror(errno) );
    csploit_secure_zero(l, sizeof(login));
    free(l);
    return -1;
  }
  l->user_len = user_len;
  list_add(&users, (node *) l);
  return 0;
}

/**
 * @brief load users from ::USERS_FILE
 * @returns 0 on success, -1 on error (daemon must not start).
 */
int load_users() {
  char buff[USERS_FILE_MAX + 1];
  struct stat st;
  ssize_t count, total;
  int fd, ret;
  char *pos, *line_end;

  memset(&users, 0, sizeof(list));
  ret = -1;

  fd = open(USERS_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if(fd == -1) {
    print( ERROR, "cannot open \"" USERS_FILE "\": %s "
           "(the app must write it, mode 0600, before starting the daemon)",
           strerror(errno) );
    return -1;
  }

  if(fstat(fd, &st) || !S_ISREG(st.st_mode) ||
     !daemon_uid_allowed(st.st_uid) || (st.st_mode & 0077) ||
     st.st_size <= 0 || st.st_size > USERS_FILE_MAX) {
    print( ERROR, "\"" USERS_FILE "\" must be a regular file owned by "
           "root/app with mode 0600 or stricter" );
    goto exit;
  }

  total = 0;
  while(total < USERS_FILE_MAX &&
        (count = read(fd, buff + total, USERS_FILE_MAX - total)) > 0)
    total += count;
  if(count < 0) {
    print( ERROR, "read users: %s", strerror(errno) );
    goto exit;
  }
  buff[total] = '\0';

  pos = buff;
  ret = 0;
  while(*pos) {
    line_end = strchr(pos, '\n');
    if(line_end)
      *line_end = '\0';
    /* trim trailing CR/space */
    {
      size_t len = strlen(pos);
      while(len && (pos[len - 1] == '\r' || pos[len - 1] == ' ' ||
                    pos[len - 1] == '\t'))
        pos[--len] = '\0';
    }
    if(pos[0] && pos[0] != '#') {
      if(load_user(pos))
        ret = -1;
    }
    if(!line_end)
      break;
    pos = line_end + 1;
  }

  if(!users.head) {
    print( ERROR, "no valid user in \"" USERS_FILE "\"" );
    ret = -1;
  }

  exit:
  csploit_secure_zero(buff, sizeof(buff));
  close(fd);
  if(ret)
    unload_users();
  return ret;
}

void unload_users() {
  login *l;

  while((l = (login *) queue_get(&users))) {
    free(l->user);
    csploit_secure_zero(l, sizeof(login));
    free(l);
  }
}

static login *find_user(const char *user) {
  login *l;
  size_t len = strlen(user);

  for(l = (login *) users.head; l; l = (login *) l->next) {
    if(l->user_len == len && !memcmp(l->user, user, len))
      return l;
  }
  return NULL;
}

static int fill_random(unsigned char *out, size_t len) {
  size_t done = 0;

  while(done < len) {
#ifdef SYS_getrandom
    ssize_t n = syscall(SYS_getrandom, out + done, len - done, 0);
#else
    ssize_t n = -1;
    errno = ENOSYS;
#endif
    if(n < 0) {
      if(errno == EINTR)
        continue;
      break;
    }
    done += (size_t) n;
  }
  if(done == len)
    return 0;

  /* fallback: /dev/urandom */
  {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if(fd < 0)
      return -1;
    done = 0;
    while(done < len) {
      ssize_t n = read(fd, out + done, len - done);
      if(n < 0 && errno == EINTR)
        continue;
      if(n <= 0) {
        close(fd);
        return -1;
      }
      done += (size_t) n;
    }
    close(fd);
  }
  return 0;
}

static int send_auth_status(conn_node *c, char code) {
  message *reply;
  struct auth_status_info *info;

  reply = create_message(get_sequence(&(c->ctrl_seq), &(c->control.mutex)),
                         sizeof(struct auth_status_info), CTRL_ID);
  if(!reply) {
    print( ERROR, "cannot create message" );
    return -1;
  }
  info = (struct auth_status_info *) reply->data;
  info->auth_code = code;
  if(enqueue_message(&(c->outcoming), reply)) {
    print( ERROR, "cannot enqueue message" );
    free_message(reply);
    return -1;
  }
  return 0;
}

/* Reply AUTH_FAIL and freeze the connection briefly, as before. */
static int auth_fail(conn_node *c) {
  int ret = send_auth_status(c, AUTH_FAIL);

  pthread_mutex_lock(&(c->control.mutex));
  c->freeze = 1;
  pthread_mutex_unlock(&(c->control.mutex));
  pthread_cond_broadcast(&(c->control.cond));

  sleep(AUTH_FAIL_DELAY);

  pthread_mutex_lock(&(c->control.mutex));
  c->freeze = 0;
  pthread_mutex_unlock(&(c->control.mutex));
  pthread_cond_broadcast(&(c->control.cond));

  return ret;
}

int on_unathorized_request(conn_node *c, message *m __attribute__((unused))) {
  print( ERROR, "received a control message from an unauthorized client" );
  return send_auth_status(c, AUTH_FAIL);
}

/**
 * @brief handle an ::AUTH request: issue a fresh challenge.
 *
 * The request must carry exactly one string (the username).  A second
 * string means the old replayable-hash protocol: rejected.  Unknown
 * usernames still get a challenge so the reply does not reveal which
 * users exist; their response can never verify.
 */
int on_auth_request(conn_node *c, message *m) {
  char *user, *extra;
  struct auth_info *auth_info;
  struct auth_challenge_info *challenge;
  message *reply;
  unsigned char nonce[AUTH_NONCE_LEN];
  int already_logged;

  pthread_mutex_lock(&(c->control.mutex));
  already_logged = c->logged;
  pthread_mutex_unlock(&(c->control.mutex));
  if(already_logged)
    return send_auth_status(c, AUTH_OK);

  if(!m || !m->data || m->head.size < sizeof(struct auth_info))
    return auth_fail(c);

  auth_info = (struct auth_info *) m->data;
  user = string_array_next(m, auth_info->data, NULL);
  extra = user ? string_array_next(m, auth_info->data, user) : NULL;

  if(!user || extra || !username_valid(user, strlen(user))) {
    print( ERROR, "malformed AUTH request (old hash protocol is rejected)" );
    return auth_fail(c);
  }

  pthread_mutex_lock(&(c->control.mutex));
  c->auth_attempts++;
  if(c->auth_attempts > AUTH_MAX_ATTEMPTS) {
    pthread_mutex_unlock(&(c->control.mutex));
    print( ERROR, "too many authentication attempts" );
    return auth_fail(c);
  }
  pthread_mutex_unlock(&(c->control.mutex));

  if(fill_random(nonce, sizeof(nonce))) {
    print( ERROR, "cannot get random nonce" );
    return auth_fail(c);
  }

  pthread_mutex_lock(&(c->control.mutex));
  memset(c->auth_user, 0, sizeof(c->auth_user));
  memcpy(c->auth_user, user, strlen(user));
  memcpy(c->auth_nonce, nonce, sizeof(nonce));
  c->auth_deadline = time(NULL) + AUTH_CHALLENGE_TTL_SEC;
  c->auth_pending = 1;
  c->auth_user_known = find_user(user) != NULL;
  pthread_mutex_unlock(&(c->control.mutex));

  reply = create_message(get_sequence(&(c->ctrl_seq), &(c->control.mutex)),
                         sizeof(struct auth_challenge_info), CTRL_ID);
  if(!reply) {
    print( ERROR, "cannot create message" );
    return -1;
  }
  challenge = (struct auth_challenge_info *) reply->data;
  challenge->auth_code = (char) AUTH_CHALLENGE;
  memcpy(challenge->nonce, nonce, sizeof(nonce));
  csploit_secure_zero(nonce, sizeof(nonce));

  if(enqueue_message(&(c->outcoming), reply)) {
    print( ERROR, "cannot enqueue message" );
    free_message(reply);
    return -1;
  }
  return 0;
}

/**
 * @brief handle an ::AUTH_RESPONSE: verify the HMAC in constant time.
 * The nonce is consumed whatever the outcome (single use).
 */
int on_auth_response(conn_node *c, message *m) {
  struct auth_response_info *response;
  unsigned char expected[AUTH_MAC_LEN];
  unsigned char nonce[AUTH_NONCE_LEN];
  char user[AUTH_USERNAME_MAX + 1];
  /* domain || 0x00 || username || 0x00, built for the HMAC parts */
  unsigned char prefix[sizeof(AUTH_DOMAIN) + AUTH_USERNAME_MAX + 1];
  size_t prefix_len;
  login *l;
  int ok = 0;

  pthread_mutex_lock(&(c->control.mutex));
  if(!c->auth_pending || time(NULL) > c->auth_deadline) {
    c->auth_pending = 0;
    csploit_secure_zero(c->auth_nonce, sizeof(c->auth_nonce));
    pthread_mutex_unlock(&(c->control.mutex));
    print( ERROR, "AUTH_RESPONSE without a live challenge" );
    return auth_fail(c);
  }
  memcpy(nonce, c->auth_nonce, sizeof(nonce));
  memcpy(user, c->auth_user, sizeof(user));
  c->auth_pending = 0;
  csploit_secure_zero(c->auth_nonce, sizeof(c->auth_nonce));
  pthread_mutex_unlock(&(c->control.mutex));

  if(!m || !m->data ||
     m->head.size != sizeof(struct auth_response_info)) {
    print( ERROR, "malformed AUTH_RESPONSE" );
    csploit_secure_zero(nonce, sizeof(nonce));
    return auth_fail(c);
  }
  response = (struct auth_response_info *) m->data;

  l = find_user(user);
  if(l) {
    memcpy(prefix, AUTH_DOMAIN, sizeof(AUTH_DOMAIN)); /* includes NUL */
    prefix_len = sizeof(AUTH_DOMAIN);
    memcpy(prefix + prefix_len, user, strlen(user) + 1); /* + NUL */
    prefix_len += strlen(user) + 1;

    csploit_hmac_sha256(l->secret, AUTH_SECRET_LEN,
                        prefix, prefix_len,
                        nonce, sizeof(nonce),
                        NULL, 0,
                        expected);
    ok = csploit_ct_equal(expected, response->mac, AUTH_MAC_LEN);
    csploit_secure_zero(expected, sizeof(expected));
  }
  csploit_secure_zero(nonce, sizeof(nonce));

  if(!ok) {
    print( ERROR, "authentication failed" );
    return auth_fail(c);
  }

  pthread_mutex_lock(&(c->control.mutex));
  c->logged = 1;
  c->auth_attempts = 0;
  pthread_mutex_unlock(&(c->control.mutex));
#ifndef NDEBUG
  print( DEBUG, "user '%s' logged in (uid=%d)", user, (int) c->peer_uid );
#endif
  return send_auth_status(c, AUTH_OK);
}
