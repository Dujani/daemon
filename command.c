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

#define _GNU_SOURCE // required for pipe2
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <semaphore.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>
#include <stddef.h>
#include <signal.h>
#include <stdint.h>
#include <limits.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include "cSploitd.h"

#include <csploit/logger.h>
#include <csploit/message.h>
#include <csploit/sequence.h>
#include <csploit/control_messages.h>
#include <csploit/str_array.h>

#include "child.h"
#include "connection.h"
#include "command.h"
#include "handler.h"

/**
 * @brief notify the command receiver that a chid printed a line on it's stderr.
 * @param c the child hat generated @p line
 * @param line the line received from the child stderr
 * @returns 0 on success, -1 on error.
 */
int on_cmd_stderr(child_node *c, char *line) {
  /* Chunk long lines: the protocol size field is uint16_t and a single
   * stderr line can be far longer than 64 KiB.  The old code reserved a
   * truncated size and memcpy()ed the whole line over the heap. */
  const size_t max_chunk = (size_t) UINT16_MAX - sizeof(struct cmd_stderr_info) - 1;
  size_t total, offset;

  if(!c || !line)
    return -1;

  total = strlen(line);
  offset = 0;

  do {
    message *m;
    struct cmd_stderr_info *stderr_info;
    size_t chunk = total - offset;
    uint16_t seq;

    if(chunk > max_chunk)
      chunk = max_chunk;

    seq = get_sequence(&(c->conn->ctrl_seq), &(c->conn->control.mutex));
    m = create_message(seq, sizeof(struct cmd_stderr_info) + chunk + 1, CTRL_ID);
    if(!m) {
      print(ERROR, "cannot create messages");
      return -1;
    }

    stderr_info = (struct cmd_stderr_info *) m->data;
    stderr_info->cmd_action = CMD_STDERR;
    stderr_info->id = c->id;
    memcpy(stderr_info->line, line + offset, chunk);
    stderr_info->line[chunk] = '\0';

    if(enqueue_message(&(c->conn->outcoming), m)) {
      print(ERROR, "cannot enqueue messages");
      free_message(m);
      return -1;
    }

    offset += chunk;
  } while(offset < total);

  return 0;
}


/**
 * @brief notify the command receiver that a child has exited
 * @param c the terminated child
 * @param status the child status returned by waitpid()
 * @returns 0 on success, -1 on error.
 */
int on_child_done(child_node *c, int status) {
  struct message *msg;
  struct cmd_end_info *end_info;
  struct cmd_died_info *died_info;
  uint16_t seq;
  
  seq = get_sequence(&(c->conn->ctrl_seq), &(c->conn->control.mutex));
  
  if(WIFEXITED(status)) {
    msg = create_message(seq, sizeof(struct cmd_end_info), CTRL_ID);
  } else {
    msg = create_message(seq, sizeof(struct cmd_died_info), CTRL_ID);
  }
  
  if(!msg) {
    print( ERROR, "cannot create messages" );
    return -1;
  }
  
  if(WIFEXITED(status)) {
    end_info = (struct cmd_end_info *) msg->data;
    end_info->cmd_action = CMD_END;
    end_info->id = c->id;
    end_info->exit_value = WEXITSTATUS(status);
  } else {
    died_info = (struct cmd_died_info *) msg->data;
    died_info->cmd_action = CMD_DIED;
    died_info->id = c->id;
    
    if(WIFSIGNALED(status)) {
      died_info->signal = WTERMSIG(status);
    } else {
      print(ERROR, "child exited unexpectly. status=%0*X", (int) sizeof(int), status);
      died_info->signal = 0;
    }
  }
  
  if(enqueue_message(&(c->conn->outcoming), msg)) {
    print( ERROR, "cannot enqueue messages" );
    free_message(msg);
    return -1;
  }
  
  return 0;
}

/// data extracted from ::cmd_start_info
struct cmd_start_data {
  int argc;         ///< ::argv size
  char free_argv0;  ///< should argv[0] be freed ?
  char **argv;      ///< command arguments
  /**
   * @brief start of environment inside the received message body.
   * 
   * while using another char* array can seems more clear,
   * it is very unefficient.
   * we have to read the environment from the message,
   * store it allocating memory,
   * read it again and call putenv for every argument.
   * 
   * we can just read the environment from the message
   * and directly call putenv. and ge very higher performance.
   */
  char *env_start;
};

/**
 * @brief free all resources used ::cmd_start_data
 * @param data a the ::cmd_start_dta to free
 */
void free_start_data(struct cmd_start_data *data) {
  int i;
  
  if(data->argv) {
    i = (data->free_argv0 ? 0 : 1);
    for(;i < data->argc;i++)
      if(data->argv[i])
        free(data->argv[i]);
    free(data->argv);
  }
  
  free(data);
}

/**
 * @brief read ::cmd_start_data from @p m
 * @param m the message to parse
 * @param skip_argv0 start building from argv[1]
 * @returns a ::cmd_start_data pointer on success, NULL on error.
 */
struct cmd_start_data *extract_start_data(message *m, char skip_argv0) {
  char *arg, *end;
  int i, n;
  size_t size;
  struct cmd_start_data *data;
  struct cmd_start_info *start_info;
  
  if(!m || !m->data || m->head.size < sizeof(struct cmd_start_info)) {
    print( ERROR, "message too small for cmd_start_info");
    return NULL;
  }

  start_info = (struct cmd_start_info *) m->data;

  if(start_info->argc > 128) {
    print( ERROR, "argc too large ( argc=%d )", start_info->argc);
    return NULL;
  }

  n = string_array_size(m, start_info->data);

  if(n < 0) {
    print( ERROR, "malformed string array");
    return NULL;
  }
  
  if(!n && !skip_argv0) {
    print( ERROR, "empty array");
    return NULL;
  }
  
  data = malloc(sizeof(struct cmd_start_data));
  
  if(!data) {
    print( ERROR, "malloc: %s", strerror(errno));
    return NULL;
  }
  
  memset(data, 0, sizeof(struct cmd_start_data));
  
  if(start_info->argc > n) {
    print( ERROR, "argc out of bounds ( argc=%d, n=%d )", start_info->argc, n);
    goto error;
  }
  
  data->argc = start_info->argc;
  
  if(skip_argv0) {
    i=1;
    data->argc++;
  } else {
    i=0;
    data->free_argv0 = 1;
  }
  
  size = (sizeof(char *) * (data->argc+1));
  data->argv = malloc(size);
  
  if(!data->argv) {
    print( ERROR, "malloc: %s", strerror(errno) );
    goto error;
  }
  
  memset(data->argv, 0, size);
  
  end = m->data + m->head.size;
  arg=NULL;
  
  for(;i < data->argc && (arg=string_array_next(m, start_info->data, arg)); i++) {
    data->argv[i] = strndup(arg, (end-arg));
    
    if(!data->argv[i]) {
      print( ERROR, "strndup: %s", strerror(errno));
      goto error;
    }
  }
  
  if(i < data->argc) {
    print( ERROR, "argv truncated ( got=%d, argc=%d )", i, data->argc);
    goto error;
  }

  if(arg) {
    data->env_start = string_array_next(m, start_info->data, arg);
  }
  
  return data;

  error:
  
  free_start_data(data);
  
  return NULL;
}


/*
 * Command execution policy.
 *
 * "raw" and "blind" let the client choose the program, so they are
 * restricted to an allowlist of absolute programs that the Java side
 * actually uses (audited in fix-java):
 *   system programs (resolved only in fixed system dirs):
 *     iptables (IPTables), ip (Ip), du (SettingsFragment),
 *     test/mount (ExecChecker), rm (UpdateService/wipe),
 *     which (UpdateService/Ruby), touch/chmod (ExecChecker, replacing
 *     the old "sh -c 'touch && chmod && test && rm'"),
 *     sysctl (replacing "sh -c 'echo 1 > /proc/sys/.../ip_forward'").
 *   Ruby/MSF programs (resolved only in the validated client PATH
 *   dirs, i.e. ruby/bin and the MSF root): gem, bundle, ruby.
 * Notably absent: "sh".  An authenticated client therefore cannot get
 * an arbitrary root shell through raw/blind any more; Java must use
 * the individual allowlisted commands above instead of Shell.
 * Other handlers run their fixed argv0 (tools/... under the base dir,
 * or a bare name like msfrpcd resolved in the validated PATH).
 *
 * Environment is built from scratch: fixed PATH, HOME/TMPDIR under the
 * base dir (or a validated client HOME), LANG/USER/LOGNAME.  The only
 * client variables accepted are PATH (entries validated: absolute, no
 * "..", trusted owner/mode), HOME (validated dir) and RUBYLIB
 * (absolute entries).  LD_*, and anything else, is rejected, so the
 * client cannot inject a dynamic-linker or interpreter preload into a
 * root child.  Children execve() an absolute path with a fixed cwd
 * (base dir or the handler workdir under it) and no inherited fds
 * beyond stdio.
 */
#define FIXED_PATH "/system/bin:/system/xbin:/vendor/bin:/product/bin"
static const char *const system_dirs[] = {
  "/system/bin", "/system/xbin", "/vendor/bin", "/product/bin",
  "/bin", "/usr/bin", NULL
};
static const char *const system_cmds[] = {
  "iptables", "ip", "du", "test", "mount", "rm", "which",
  "touch", "chmod", "sysctl", NULL
};
static const char *const path_cmds[] = {
  "gem", "bundle", "ruby", NULL
};

struct child_env {
  char **envp;
  char **path_dirs;      /* validated client PATH dirs */
  int n_path_dirs;
  char *resolved;        /* absolute program path */
  char *cwd;             /* absolute working directory */
};

static void free_child_env(struct child_env *e) {
  int i;
  if(!e)
    return;
  if(e->envp) {
    for(i = 0; e->envp[i]; i++)
      free(e->envp[i]);
    free(e->envp);
  }
  if(e->path_dirs) {
    for(i = 0; i < e->n_path_dirs; i++)
      free(e->path_dirs[i]);
    free(e->path_dirs);
  }
  free(e->resolved);
  free(e->cwd);
  free(e);
}

static int in_list(const char *const *list, const char *value) {
  int i;
  for(i = 0; list[i]; i++)
    if(!strcmp(list[i], value))
      return 1;
  return 0;
}

static int has_dotdot(const char *path) {
  const char *p = path;
  while(*p) {
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t) (slash - p) : strlen(p);
    if(len == 2 && p[0] == '.' && p[1] == '.')
      return 1;
    if(!slash)
      break;
    p = slash + 1;
  }
  return 0;
}

/* dir/executable owned by root/app, not group/world writable */
static int trusted_path(const char *path, int want_dir) {
  struct stat st;

  if(stat(path, &st))
    return 0;
  if(want_dir ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode))
    return 0;
  if(!daemon_uid_allowed(st.st_uid) || (st.st_mode & 0022))
    return 0;
  if(!want_dir && access(path, X_OK))
    return 0;
  return 1;
}

static char *resolve_in_dirs(const char *name, const char *const *dirs,
                             int n_dirs) {
  char candidate[PATH_MAX];
  int i;

  for(i = 0; i < n_dirs && dirs[i]; i++) {
    if(snprintf(candidate, sizeof(candidate), "%s/%s", dirs[i], name) >=
       (int) sizeof(candidate))
      continue;
    if(trusted_path(candidate, 0))
      return strdup(candidate);
  }
  return NULL;
}

static int split_colon_dirs(const char *value, char ***out_dirs,
                            int *out_count, int validate_dirs) {
  char *copy, *saveptr, *tok;
  char **dirs;
  int count, cap;

  *out_dirs = NULL;
  *out_count = 0;
  copy = strdup(value);
  if(!copy)
    return -1;
  cap = 8;
  count = 0;
  dirs = malloc(sizeof(char *) * cap);
  if(!dirs) {
    free(copy);
    return -1;
  }

  for(tok = strtok_r(copy, ":", &saveptr); tok;
      tok = strtok_r(NULL, ":", &saveptr)) {
    if(tok[0] != '/' || has_dotdot(tok) || strlen(tok) > 512 ||
       (validate_dirs && !trusted_path(tok, 1))) {
      print( ERROR, "rejecting unsafe PATH/RUBYLIB entry" );
      goto error;
    }
    if(count == cap) {
      char **bigger;
      cap *= 2;
      if(cap > 64)
        goto error;
      bigger = realloc(dirs, sizeof(char *) * cap);
      if(!bigger)
        goto error;
      dirs = bigger;
    }
    dirs[count] = strdup(tok);
    if(!dirs[count])
      goto error;
    count++;
  }
  free(copy);
  *out_dirs = dirs;
  *out_count = count;
  return 0;

  error:
  while(count > 0)
    free(dirs[--count]);
  free(dirs);
  free(copy);
  return -1;
}

static char *join_env(const char *key, const char *value) {
  char *out;
  if(asprintf(&out, "%s=%s", key, value) == -1)
    return NULL;
  return out;
}

/*
 * Build the sanitized child environment from the client-supplied
 * entries (string array starting at env_start, may be NULL).
 */
static struct child_env *build_child_env(message *msg,
                                         struct cmd_start_info *info,
                                         char *env_start) {
  struct child_env *e;
  char *client_home = NULL, *client_rubylib = NULL, *client_path = NULL;
  char *cur, *path_value = NULL;
  int i, n_env;

  e = calloc(1, sizeof(struct child_env));
  if(!e)
    return NULL;

  for(cur = env_start; cur;
      cur = string_array_next(msg, info->data, cur)) {
    char *eq = strchr(cur, '=');
    size_t key_len;
    char **slot;

    if(!eq || eq == cur) {
      print( ERROR, "malformed environment entry" );
      goto error;
    }
    key_len = (size_t) (eq - cur);
    if(key_len == 4 && !strncmp(cur, "HOME", 4))
      slot = &client_home;
    else if(key_len == 4 && !strncmp(cur, "PATH", 4))
      slot = &client_path;
    else if(key_len == 7 && !strncmp(cur, "RUBYLIB", 7))
      slot = &client_rubylib;
    else {
      /* LD_PRELOAD and friends end here */
      print( ERROR, "environment variable not allowed" );
      goto error;
    }
    if(*slot) {
      print( ERROR, "duplicate environment variable" );
      goto error;
    }
    if(!eq[1] || strlen(eq + 1) > 4096) {
      print( ERROR, "environment value missing or too long" );
      goto error;
    }
    *slot = strdup(eq + 1);
    if(!*slot)
      goto error;
  }

  if(client_path) {
    if(split_colon_dirs(client_path, &e->path_dirs, &e->n_path_dirs, 1))
      goto error;
  }
  if(client_home &&
     (client_home[0] != '/' || has_dotdot(client_home) ||
      !trusted_path(client_home, 1))) {
    print( ERROR, "rejecting unsafe HOME" );
    goto error;
  }
  if(client_rubylib) {
    char **dirs;
    int n_dirs, j;
    if(split_colon_dirs(client_rubylib, &dirs, &n_dirs, 0))
      goto error;
    for(j = 0; j < n_dirs; j++)
      free(dirs[j]);
    free(dirs);
  }

  /* PATH = fixed dirs + validated client dirs */
  {
    size_t len = strlen(FIXED_PATH) + 1;
    for(i = 0; i < e->n_path_dirs; i++)
      len += strlen(e->path_dirs[i]) + 1;
    path_value = malloc(len);
    if(!path_value)
      goto error;
    strcpy(path_value, FIXED_PATH);
    for(i = 0; i < e->n_path_dirs; i++) {
      strcat(path_value, ":");
      strcat(path_value, e->path_dirs[i]);
    }
  }

  e->envp = calloc(8, sizeof(char *));
  if(!e->envp)
    goto error;
  n_env = 0;
  e->envp[n_env++] = join_env("PATH", path_value);
  if(client_home) {
    e->envp[n_env++] = join_env("HOME", client_home);
  } else {
    char home[PATH_MAX];
    snprintf(home, sizeof(home), "%s/home", daemon_base_dir);
    e->envp[n_env++] = join_env("HOME", home);
  }
  {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s/tmp", daemon_base_dir);
    e->envp[n_env++] = join_env("TMPDIR", tmp);
  }
  e->envp[n_env++] = join_env("LANG", "C.UTF-8");
  e->envp[n_env++] = join_env("USER", "root");
  e->envp[n_env++] = join_env("LOGNAME", "root");
  if(client_rubylib)
    e->envp[n_env++] = join_env("RUBYLIB", client_rubylib);
  e->envp[n_env] = NULL;
  for(i = 0; i < n_env; i++)
    if(!e->envp[i])
      goto error;

  free(client_home);
  free(client_rubylib);
  free(client_path);
  free(path_value);
  return e;

  error:
  free(client_home);
  free(client_rubylib);
  free(client_path);
  free(path_value);
  free_child_env(e);
  return NULL;
}

/*
 * Resolve the program to an absolute, trusted path.
 * raw/blind: client-chosen argv0, allowlist only.
 * other handlers: their fixed argv0.
 */
static int resolve_program(handler *h, struct cmd_start_data *data,
                           struct child_env *e) {
  int is_raw_blind = !strcmp(h->name, "raw") || !strcmp(h->name, "blind");
  const char *argv0 = data->argv[0];

  if(is_raw_blind) {
    const char *base = strrchr(argv0, '/');
    base = base ? base + 1 : argv0;

    if(!base[0]) {
      print( ERROR, "empty command" );
      return -1;
    }
    if(strchr(argv0, '/')) {
      /* absolute path only, and only where the allowlist allows it */
      char dir[PATH_MAX];
      size_t dir_len = (size_t) (base - argv0 - 1);
      int dir_ok = 0, i;

      if(argv0[0] != '/' || dir_len == 0 || dir_len >= sizeof(dir) ||
         has_dotdot(argv0)) {
        print( ERROR, "command path not allowed" );
        return -1;
      }
      memcpy(dir, argv0, dir_len);
      dir[dir_len] = '\0';
      if(in_list(system_cmds, base) && in_list(system_dirs, dir))
        dir_ok = 1;
      if(in_list(path_cmds, base)) {
        for(i = 0; i < e->n_path_dirs; i++)
          if(!strcmp(e->path_dirs[i], dir))
            dir_ok = 1;
      }
      if(!dir_ok || !trusted_path(argv0, 0)) {
        print( ERROR, "command '%s' not in allowlist", base );
        return -1;
      }
      e->resolved = strdup(argv0);
    } else if(in_list(system_cmds, base)) {
      e->resolved = resolve_in_dirs(base, system_dirs, 6);
    } else if(in_list(path_cmds, base)) {
      e->resolved = resolve_in_dirs(base,
                                    (const char *const *) e->path_dirs,
                                    e->n_path_dirs);
    } else {
      print( ERROR, "command '%s' not in allowlist", base );
      return -1;
    }
  } else if(!strchr(argv0, '/')) {
    /* bare fixed name (msfrpcd): validated client PATH, then system */
    e->resolved = resolve_in_dirs(argv0,
                                  (const char *const *) e->path_dirs,
                                  e->n_path_dirs);
    if(!e->resolved)
      e->resolved = resolve_in_dirs(argv0, system_dirs, 6);
  } else {
    char candidate[PATH_MAX];
    int written;
    if(h->workdir)
      written = snprintf(candidate, sizeof(candidate), "%s/%s/%s",
                         daemon_base_dir, h->workdir, argv0);
    else
      written = snprintf(candidate, sizeof(candidate), "%s/%s",
                         daemon_base_dir, argv0);
    if(written >= (int) sizeof(candidate) || !trusted_path(candidate, 0)) {
      print( ERROR, "handler program '%s' missing or untrusted", argv0 );
      return -1;
    }
    e->resolved = strdup(candidate);
  }

  if(!e->resolved) {
    print( ERROR, "cannot resolve program for handler '%s'", h->name );
    return -1;
  }

  /* fixed cwd: handler workdir under the base dir, else the base dir */
  if(h->workdir) {
    if(asprintf(&e->cwd, "%s/%s", daemon_base_dir, h->workdir) == -1)
      return -1;
  } else {
    e->cwd = strdup(daemon_base_dir);
  }
  if(!e->cwd || !trusted_path(e->cwd, 1)) {
    print( ERROR, "working directory missing or untrusted" );
    return -1;
  }
  return 0;
}

/**
 * @brief handle a start command request.
 * @param msg the request ::message.
 * @param conn the connection that send the @p message
 * @returns a reply message on success, NULL on error.
 */
message *on_cmd_start(conn_node *conn, message *msg) {
  struct cmd_start_data *data;
  struct child_env *cenv;
  char *cmd;
  handler *h;
  child_node *c;
  int pin[2],pout[2],perr[2],pexec[2];
  int i;
  struct cmd_start_info *request_info;
  struct cmd_started_info *reply_info;
  pid_t pid;
  uint16_t seq;
  
  c = NULL;
  cmd = NULL;
  cenv = NULL;
  pid = 0;
  seq = 0;
  h = NULL;
  // ensure to set piped fd to invalid one,
  // or close(2) will close unexpected fd. ( like our stdin if 0 )
  pin[0] = pin[1] = pout[0] = pout[1] = perr[0] = perr[1] = pexec[0] = pexec[1] = -1;
  data=NULL;

  if(!msg || !msg->data || msg->head.size < sizeof(struct cmd_start_info)) {
    print( ERROR, "message too small for cmd_start_info" );
    goto start_fail;
  }
  request_info = (struct cmd_start_info *)msg->data;

  {
    child_node *existing;
    int child_count = 0;
    pthread_mutex_lock(&(conn->children.control.mutex));
    for(existing=(child_node *)conn->children.list.head; existing;
        existing=(child_node *)existing->next)
      child_count++;
    pthread_mutex_unlock(&(conn->children.control.mutex));
    if(child_count >= 64) {
      print( ERROR, "too many children for this connection" );
      goto start_fail;
    }
  }
  seq = msg->head.seq;
  
  c = create_child(conn);
  if(!c) {
    print( ERROR, "cannot craete a new child" );
    goto start_fail;
  }
  
  for(h=(handler *)handlers.head;h && h->id != request_info->hid;h=(handler *)h->next);
  c->handler = h;
  
  if(!c->handler) {
    print( ERROR, "handler #%d not found", request_info->hid );
    goto start_fail;
  }
  
  cmd = (char *)c->handler->argv0;
  
  data = extract_start_data(msg, (cmd ? 1 : 0));
  if(!data) {
    print( ERROR, "cannot extract data" );
    goto start_fail;
  }
  
  if(cmd) {
    data->argv[0] = cmd;
  }

  /* sanitized environment + allowlisted absolute program + fixed cwd,
   * all decided in the parent before fork() */
  cenv = build_child_env(msg, request_info, data->env_start);
  if(!cenv) {
    print( ERROR, "cannot build sanitized environment" );
    goto start_fail;
  }
  if(resolve_program(h, data, cenv))
    goto start_fail;
  if(data->free_argv0)
    free(data->argv[0]);
  data->argv[0] = cenv->resolved;
  data->free_argv0 = 0;
  
  if(pipe2(pexec, O_CLOEXEC)) {
    print( ERROR, "exec pipe: %s", strerror(errno) );
    goto start_fail;
  }
  
  if(h->have_stdin && pipe2(pin, O_CLOEXEC)) {
    print( ERROR, "input pipe: %s", strerror(errno) );
    goto start_fail;
  }
  
  if(h->have_stdout && pipe2(pout, O_CLOEXEC)) {
    print( ERROR, "output pipe: %s", strerror(errno) );
    goto start_fail;
  }
  
  if(pipe2(perr, O_CLOEXEC)) {
    print( ERROR, "error pipe: %s", strerror(errno));
    goto start_fail;
  }
  
  
  if((pid = fork()) < 0) {
    print( ERROR, "fork: %s", strerror(errno) );
    goto start_fail;
  } else if(!pid) {
    // child: only async-signal-safe-ish calls from here to execve().
    // The exec-error pipe is moved to fd 3 (FD_CLOEXEC: it closes on a
    // successful exec, which is how the parent knows we made it), then
    // every other inherited fd is closed so root children never leak
    // the listening socket, client sockets or the log file.
    int err_no;

    close(pexec[0]);
    if(pin[1] >= 0) close(pin[1]);
    if(pout[0] >= 0) close(pout[0]);
    if(perr[0] >= 0) close(perr[0]);

    if(pin[0] == -1 || pout[1] == -1) {
      i = open("/dev/null", O_RDWR | O_CLOEXEC);
      if(i < 0)
        goto error;
      if(pin[0] == -1)
        pin[0] = i;
      if(pout[1] == -1)
        pout[1] = (pin[0] == i) ? dup(i) : i;
      if(pin[0] != i && pout[1] != i)
        close(i);
    }

    if(dup2(pin[0], STDIN_FILENO) < 0 ||
       dup2(pout[1], STDOUT_FILENO) < 0 ||
       dup2(perr[1], STDERR_FILENO) < 0)
      goto error;

    if(pexec[1] != 3) {
      if(dup2(pexec[1], 3) < 0)
        goto error;
      pexec[1] = 3;
    }

#ifdef SYS_close_range
    syscall(SYS_close_range, 4, ~0U, 0);
#else
    {
      long max_fd = sysconf(_SC_OPEN_MAX);
      long fd;
      if(max_fd < 0 || max_fd > 65536)
        max_fd = 65536;
      for(fd = 4; fd < max_fd; fd++)
        close((int) fd);
    }
#endif

    umask(0027);

    if(chdir(cenv->cwd))
      goto error;

    execve(cenv->resolved, data->argv, cenv->envp);

    error:
    err_no = errno ? errno : EIO;
    if(write(pexec[1], &err_no, sizeof(err_no)) < 0) {
      /* parent will see a broken pipe and report CMD_FAIL anyway */
    }
    _exit(127);
  } else {
    // parent
    close(pexec[1]); pexec[1] = -1;
    close(pin[0]);   pin[0] = -1;
    close(pout[1]);  pout[1] = -1;
    close(perr[1]);  perr[1] = -1;

    free_start_data(data);
    data = NULL;
    free_child_env(cenv);
    cenv = NULL;

    {
      ssize_t exec_read;
      int child_errno = 0;
      do {
        exec_read = read(pexec[0], &child_errno, sizeof(child_errno));
      } while(exec_read < 0 && errno == EINTR);
      if(exec_read != 0) {
        /* child reported an exec failure (or the pipe broke) */
        if(exec_read == (ssize_t) sizeof(child_errno) && child_errno)
          print( ERROR, "execve: %s", strerror(child_errno) );
        close(pexec[0]); pexec[0] = -1;
        waitpid(pid, NULL, 0);
        pid = 0;
        goto start_fail;
      }
    }
#ifndef NDEBUG
    print( DEBUG, "successfully started a child for '%s' (pid=%d)", h->name, pid );
#endif
    close(pexec[0]); pexec[0] = -1;
  }

  c->pid = pid;
  
  if(h->have_stdin) {
    c->stdin_fd = pin[1];
    pin[1] = -1;
  }

  if(h->have_stdout) {
    c->stdout_fd = pout[0];
    pout[0] = -1;
  }

  c->stderr_fd = perr[0];
  perr[0] = -1;
  
  pthread_mutex_lock(&(conn->children.control.mutex));
  i = pthread_create(&(c->tid), NULL, &handle_child, c);
  if(i) {
    pthread_mutex_unlock(&(conn->children.control.mutex));
    print( ERROR, "pthread_create: %s", strerror(i) );
    goto start_fail;
  }
  list_add(&(conn->children.list), (node *)c);
  pthread_mutex_unlock(&(conn->children.control.mutex));
  
  pthread_cond_broadcast(&(conn->children.control.cond));
  
  msg = create_message(seq, sizeof(struct cmd_started_info), CTRL_ID);

  if(!msg) {
    /* The child thread owns c now and will clean it up; freeing it here
     * (the old start_fail path) was a use-after-free.  Kill the process
     * and report failure with a NULL reply instead. */
    print( ERROR, "cannot create messages" );
    kill(pid, SIGKILL);
    return NULL;
  }
  
  reply_info = (struct cmd_started_info *)msg->data;
  reply_info->cmd_action = CMD_STARTED;
  reply_info->id = c->id;
  
  return msg;
  
  start_fail:
  if(c) {
    if(c->stdin_fd >= 0)
      close(c->stdin_fd);
    if(c->stdout_fd >= 0)
      close(c->stdout_fd);
    if(c->stderr_fd >= 0)
      close(c->stderr_fd);
    free(c);
  }
  if(data)
    free_start_data(data);
  free_child_env(cenv);
  if(pexec[0] >= 0) close(pexec[0]);
  if(pexec[1] >= 0) close(pexec[1]);
  if(pin[0] >= 0) close(pin[0]);
  if(pin[1] >= 0) close(pin[1]);
  if(pout[0] >= 0) close(pout[0]);
  if(pout[1] >= 0) close(pout[1]);
  if(perr[0] >= 0) close(perr[0]);
  if(perr[1] >= 0) close(perr[1]);

  if(pid > 0) {
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
  }
  
  msg = create_message(seq, sizeof(struct cmd_fail_info), CTRL_ID);
  
  if(!msg) {
    print( ERROR, "cannot create messages" );
    return NULL;
  }
  
  ((struct cmd_fail_info *)msg->data)->cmd_action = CMD_FAIL;
  return msg;
}

/**
 * @brief handle a command signal request.
 * @param msg the request message.
 * @returns NULL, does not respond to this request.
 */
message *on_cmd_signal(conn_node *conn, message *msg) {
  child_node *c;
  struct cmd_signal_info *info;
  int sig;

  if(!msg || !msg->data || msg->head.size < sizeof(struct cmd_signal_info)) {
    print( ERROR, "message too small for cmd_signal_info" );
    return NULL;
  }

  info = (struct cmd_signal_info *)msg->data;
  sig = (int) info->signal;

  switch(sig) {
    case SIGHUP: case SIGINT: case SIGQUIT: case SIGKILL:
    case SIGTERM: case SIGUSR1: case SIGUSR2:
    case SIGSTOP: case SIGCONT:
      break;
    default:
      print( ERROR, "signal %d not allowed", sig );
      return NULL;
  }

  /* Kill while holding the children mutex and only if the child has not
   * been reaped yet, so the pid cannot be recycled under us. */
  pthread_mutex_lock(&(conn->children.control.mutex));
  for(c=(child_node *)conn->children.list.head;c && c->id != info->id;c=(child_node *) c->next);
  if(c && c->pid > 0 && !c->exited && kill(c->pid, sig)) {
    print( ERROR, "kill(%d, %d): %s", (int) c->pid, sig, strerror(errno) );
  }
  pthread_mutex_unlock(&(conn->children.control.mutex));

  return NULL;
}

/**
 * @brief handle a command request.
 * @param c the connection that send @p msg
 * @param msg the request ::message
 * @returns 0 on success, -1 on error.
 */
int on_command_request(conn_node *c, message *msg) {
  message *reply;

  if(!msg || !msg->data || msg->head.size < 1) {
    print( ERROR, "empty command message" );
    return -1;
  }

  switch(msg->data[0]) {
    case CMD_START:
      reply = on_cmd_start(c, msg);
      break;
    case CMD_SIGNAL:
      reply = on_cmd_signal(c, msg);
      break;
    default:
      print( ERROR, "unknown command '%02hhX'", msg->data[0] );
      reply = NULL;
      break;
  }
  
  if(!reply)
    return 0;
  
  if(enqueue_message(&(c->outcoming), reply)) {
    print( ERROR, "cannot enqueue message" );
    free_message(reply);
    return -1;
  }
  return 0;
}
