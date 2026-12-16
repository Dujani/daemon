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
 * 
 * 
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <dirent.h>
#include <dlfcn.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdint.h>
#include <limits.h>
#include <ctype.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <csploit/logger.h>
#include <csploit/list.h>
#include <csploit/msgqueue.h>
#include <csploit/sequence.h>
#include <csploit/control_messages.h>

#include "handler.h"
#include "connection.h"
#include "cSploitd.h"

list handlers;

/*
 * Handler loading policy (the daemon runs as root, so a handler .so is
 * root code):
 *   - only "<base>/handlers/" is scanned, base derived from
 *     /proc/self/exe, never the caller's cwd or any search path;
 *   - the directory and each .so must be owned by root or the app uid
 *     and must not be group/world writable; symlinks are refused;
 *   - file names must match ^[a-z0-9][a-z0-9_-]*\.so$  (the hyphen is
 *     needed by the real "network-radar.so"; no dots, no traversal);
 *   - handler names must match ^[a-z0-9][a-z0-9_-]*$;
 *   - "raw"/"blind" must have argv0 == NULL (their command is chosen by
 *     the client and restricted by the allowlist in command.c); every
 *     other handler must declare a fixed argv0, either a bare program
 *     name or a relative path without ".." under the base directory;
 *   - workdir, when present, is a relative path without "..".
 * Residual: checks are done on the path right before dlopen(); if the
 * app uid owns handlers/ it could swap a file in between, but the app
 * is exactly the principal allowed to supply handlers.
 */
static int name_is_safe(const char *name, size_t max_len) {
  size_t i, len = strlen(name);

  if(!len || len > max_len)
    return 0;
  if(!(islower((unsigned char) name[0]) || isdigit((unsigned char) name[0])))
    return 0;
  for(i = 1; i < len; i++) {
    char c = name[i];
    if(!(islower((unsigned char) c) || isdigit((unsigned char) c) ||
         c == '_' || c == '-'))
      return 0;
  }
  return 1;
}

static int handler_filename_is_safe(const char *name) {
  size_t len = strlen(name);
  char stem[64];

  if(len <= 3 || len >= sizeof(stem) + 3)
    return 0;
  if(strcmp(name + len - 3, ".so"))
    return 0;
  memcpy(stem, name, len - 3);
  stem[len - 3] = '\0';
  return name_is_safe(stem, sizeof(stem) - 1);
}

/* relative path, no absolute, no empty or ".." components */
static int relative_path_is_safe(const char *path) {
  const char *p = path;

  if(!path || !path[0] || path[0] == '/' || strlen(path) > 256)
    return 0;
  while(*p) {
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t) (slash - p) : strlen(p);
    if(!len || (len == 2 && p[0] == '.' && p[1] == '.'))
      return 0;
    if(!slash)
      break;
    p = slash + 1;
    if(!*p)
      return 0; /* trailing slash */
  }
  return 1;
}

static int file_is_trusted(const char *path, int want_dir) {
  struct stat st;
  int fd;

  fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if(fd < 0) {
    print( ERROR, "open '%s': %s", path, strerror(errno) );
    return 0;
  }
  if(fstat(fd, &st)) {
    print( ERROR, "fstat '%s': %s", path, strerror(errno) );
    close(fd);
    return 0;
  }
  close(fd);

  if(want_dir ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) {
    print( ERROR, "'%s' is not a %s", path, want_dir ? "directory" : "regular file" );
    return 0;
  }
  if(!daemon_uid_allowed(st.st_uid) || (st.st_mode & 0022)) {
    print( ERROR, "'%s' has unsafe owner/mode (uid=%d mode=%o), skipping",
           path, (int) st.st_uid, (unsigned int) (st.st_mode & 0777) );
    return 0;
  }
  return 1;
}

/**
 * @brief handler sanity checks
 * @param h the handler to check
 * @returns 0 on success, -1 on error.
 */
int check_handler(handler *h) {
  handler *tmp;
  int is_raw_blind;

  if(!h || !h->name || !name_is_safe(h->name, 32)) {
    print( ERROR, "handler with missing or unsafe name" );
    return -1;
  }

  if(!(h->enabled)) {
    print( WARNING, "handler '%s' disabled", h->name);
    return -1;
  }

  for(tmp=(handler *) handlers.head; tmp && tmp->id != h->id; tmp=(handler *) tmp->next);

  if(tmp) {
    print( ERROR, "handler '%s' and '%s' has the same ID ( %d ). '%s' will be disabled.",
            tmp->name, h->name, h->id, h->name);
    return -1;
  }
  for(tmp=(handler *) handlers.head; tmp && strcmp(tmp->name, h->name);
      tmp=(handler *) tmp->next);
  if(tmp) {
    print( ERROR, "duplicate handler name '%s', disabling the second one", h->name);
    return -1;
  }

  is_raw_blind = !strcmp(h->name, "raw") || !strcmp(h->name, "blind");
  if(is_raw_blind) {
    if(h->argv0) {
      print( ERROR, "handler '%s' must not declare argv0", h->name );
      return -1;
    }
  } else {
    if(!h->argv0 || !relative_path_is_safe(h->argv0)) {
      print( ERROR, "handler '%s' has missing or unsafe argv0", h->name );
      return -1;
    }
  }

  if(h->workdir && !relative_path_is_safe(h->workdir)) {
    print( ERROR, "handler '%s' has unsafe workdir", h->name );
    return -1;
  }

  return 0;
}

/**
 * @brief load all handlers found in "<base>/" ::HANDLERS_DIR
 * @returns 0 on success, -1 on error.
 */
int load_handlers() {
  DIR *d;
  struct dirent *de;
  handler *h;
  char dir_path[PATH_MAX];
  char *path;
  void *handle;
  int dir_fd;

  if(snprintf(dir_path, sizeof(dir_path), "%s/" HANDLERS_DIR,
              daemon_base_dir) >= (int) sizeof(dir_path)) {
    print( ERROR, "handlers path too long" );
    return -1;
  }

  if(!file_is_trusted(dir_path, 1))
    return -1;

  dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if(dir_fd < 0) {
    print( ERROR, "open handlers dir: %s", strerror(errno) );
    return -1;
  }
  d = fdopendir(dir_fd);
  if(!d) {
    print( ERROR, "fdopendir: %s", strerror(errno) );
    close(dir_fd);
    return -1;
  }

  while((de=readdir(d))) {
    if(!handler_filename_is_safe(de->d_name)) {
      if(strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
        print( WARNING, "skipping unsafe handler file name '%s'", de->d_name );
      continue;
    }

    if(asprintf(&path, "%s/%s", dir_path, de->d_name) == -1) {
      print( ERROR, "asprintf: %s", strerror(errno) );
      continue;
    }

    if(!file_is_trusted(path, 0)) {
      free(path);
      continue;
    }

    if(!(handle = dlopen(path, RTLD_NOW | RTLD_LOCAL))) {
      print( ERROR, "dlopen: %s", dlerror() );
      free(path);
      continue;
    }

    if(!(h = (handler *)dlsym(handle, "handler_info"))) {
      print( ERROR, "\"%s\": undefined reference to 'handler_info'", path );
      goto close;
    }

    if(check_handler(h)) {
      goto close;
    }

    h->dl_handle = handle;

    list_add(&(handlers), (node *) h);

    free(path);
    continue;

    close:

    if(dlclose(handle))
      print( ERROR, "dlclose(\"%s\"): %s", path, dlerror() );

    free(path);
  }

  closedir(d);

  if(!handlers.head) {
    print( ERROR, "no handlers found" );
    return -1;
  }

  return 0;
}

/**
 * unload all handlers by calling dlclose and removing them from list.
 */
void unload_handlers() {
  handler *h;
  
  while((h=(handler *) queue_get(&(handlers)))) {
    if(dlclose(h->dl_handle))
      print( ERROR, "dlclose on \"%s\": %s", h->name, dlerror() );
  }
}

/**
 * @brief send handlers definitions
 * @param conn the ::connection to send these definitions
 * @returns 0 on success, -1 on error.
 */
int send_handlers_list(conn_node *conn) {
  handler *h;
  message *m;
  struct hndl_list_info *handlers_info;
  struct hndl_info *handler_info;
  int ret;
  size_t array_size;
  
  ret=-1;
  array_size=0;
  
  for(h=(handler *) handlers.head;h;h=(handler *) h->next) {
    if(!h->name)
      continue;
    array_size += sizeof(struct hndl_info);
    array_size += strlen(h->name) +1;
    if(array_size > (size_t) UINT16_MAX - sizeof(struct hndl_list_info)) {
      print( ERROR, "handlers list too large" );
      goto exit;
    }
  }
  
  m = create_message(get_sequence(&(conn->ctrl_seq), &(conn->control.mutex)),
                     sizeof(struct hndl_list_info) + array_size,
                     CTRL_ID);
  
  if(!m) {
    print( ERROR, "cannot create messages" );
    goto exit;
  }
  
  handlers_info = (struct hndl_list_info *) m->data;
  handlers_info->hndl_code = HNDL_LIST;
  
  handler_info = handlers_info->list;
  
  for(h=(handler *) handlers.head;h;h=(handler *) h->next) {
    if(!h->name)
      continue;
    handler_info->id = h->id;
    handler_info->have_stdin = h->have_stdin;
    handler_info->have_stdout = h->have_stdout;
    
    memcpy(handler_info->name, h->name, strlen(h->name) + 1);
    
    handler_info = (struct hndl_info *) (
      ((char *) handler_info) + sizeof(struct hndl_info) + strlen(h->name) + 1);
  }
  
  if(enqueue_message(&(conn->outcoming), m)) {
    print( ERROR, "cannot enqueue message" );
    free_message(m);
  } else {
    ret = 0;
  }
  
  exit:
  
  return ret;
}

int on_handler_request(conn_node *c, message *m) {

  if(!m || !m->data || m->head.size < 1) {
    print( ERROR, "empty handler message" );
    return -1;
  }

  switch(m->data[0]) {
    case HNDL_LIST:
      return send_handlers_list(c);
    default:
      print( ERROR, "unknown request code: %02hhX", m->data[0] );
      return -1;
  }
}
