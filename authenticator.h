/* cSploit - a simple penetration testing suite
 * Copyright (C) 2014  Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */
#ifndef AUTHENTICATOR_H
#define AUTHENTICATOR_H

#include <csploit/list.h>

#include "auth_protocol.h"

typedef struct login {
  node *next;
  char *user;                          ///< username
  unsigned char secret[AUTH_SECRET_LEN]; ///< per-installation secret
  size_t user_len;                     ///< username length
} login;

int load_users(void);
void unload_users(void);
int on_auth_request(conn_node *, message *);
int on_auth_response(conn_node *, message *);
int on_unathorized_request(conn_node *, message *);

extern list users;

#endif
