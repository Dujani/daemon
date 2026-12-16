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
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <poll.h>

#include <csploit/message.h>
#include <csploit/buffer.h>
#include <csploit/sequence.h>
#include <csploit/io.h>
#include <csploit/logger.h>

#include "child.h"
#include "handler.h"
#include "reaper.h"
#include "command.h"
#include "connection.h"
#include "handler.h"

#define MIN(a, b) (a < b ? a : b)

/**
 * @brief create a new unique child
 * @returns a pointer to the new child or NULL on error.
 */
child_node *create_child(conn_node *conn) {
  register child_node *c;
  
  c = malloc(sizeof(child_node));
  if(!c) {
    print( ERROR, "malloc: %s", strerror(errno) );
    return NULL;
  }
  
  memset(c, 0, sizeof(child_node));
  
  c->stdout_fd = c->stdin_fd = c->stderr_fd = -1;
  c->id = get_id(&(conn->child_id), &(conn->control.mutex));
  c->conn = conn;
  
  return c;
}

/* Force out a buffered partial line (no newline yet) so a peer/tool that
 * never emits '\n' cannot grow the buffer to its cap and stall us. */
static char *flush_partial_line(buffer *b) {
  char *line;

  if(!b->buffer || b->size == 0)
    return NULL;
  line = strndup(b->buffer, b->size);
  release_buffer(b);
  return line;
}

static int process_stdout_lines(child_node *c) {
  char *line;
  int ret = 0;

  while((line = get_line_from_buffer(&(c->output_buff)))) {
    message *m = c->handler->output_parser(line);
    if(m) {
      m->head.id = c->id;
      m->head.seq = c->seq + 1;
#ifdef BROADCAST_EVENTS
      if(broadcast_message(m)) {
#else
      if(enqueue_message(&(c->conn->outcoming), m)) {
#endif
        print( ERROR, "cannot enqueue messages.");
        free_message(m);
        ret = -1;
      } else {
        c->seq++;
      }
    }
    free(line);
  }
  return ret;
}

static int process_stdout_chunk(child_node *c, char *buff, int count) {
  if(c->handler->raw_output_parser) {
    return c->handler->raw_output_parser(c, buff, count) ? -1 : 0;
  }

  if(c->handler->output_parser) {
    int ret;
    if(append_to_buffer(&(c->output_buff), buff, count)) {
      /* buffer full without a newline: flush what we have as a line */
      char *line = flush_partial_line(&(c->output_buff));
      if(line) {
        message *m = c->handler->output_parser(line);
        if(m) {
          m->head.id = c->id;
          m->head.seq = c->seq + 1;
          if(enqueue_message(&(c->conn->outcoming), m)) {
            free_message(m);
          } else {
            c->seq++;
          }
        }
        free(line);
      }
      if(append_to_buffer(&(c->output_buff), buff, count))
        return -1;
    }
    ret = process_stdout_lines(c);
    return ret;
  }

  /* send raw bytes */
  {
    message *m = create_message(c->seq + 1, (size_t) count, c->id);
    if(!m) {
      print( ERROR, "cannot create message for child output" );
      return -1;
    }
    memcpy(m->data, buff, (size_t) count);
    if(enqueue_message(&(c->conn->outcoming), m)) {
      print( ERROR, "cannot enqueue messages.");
      free_message(m);
      return -1;
    }
    c->seq++;
    return 0;
  }
}

static int process_stderr_chunk(child_node *c, buffer *bigbuff,
                                char *buff, int count) {
  char *line;
  int ret = 0;

  if(append_to_buffer(bigbuff, buff, count)) {
    line = flush_partial_line(bigbuff);
    if(line) {
      ret = on_cmd_stderr(c, line);
      free(line);
      if(ret)
        return ret;
    }
    if(append_to_buffer(bigbuff, buff, count))
      return -1;
  }

  while((line = get_line_from_buffer(bigbuff))) {
    ret = on_cmd_stderr(c, line);
    free(line);
    if(ret)
      return ret;
  }
  return 0;
}

/**
 * @brief thread routine that handle a forked process
 * @param arg the ::child_node for the forked child
 * @return 0 on success, -1 on error.
 *
 * stdout and stderr are multiplexed with poll(): reading stdout to EOF
 * before stderr (the old code) deadlocks when the child fills the
 * stderr pipe buffer.
 */
void *handle_child(void *arg) {
  child_node *c;
  int status;
  pid_t wait_res;
  void *ret;
  int io_error;
  int out_fd, err_fd;
  buffer stderr_buff;
  char *buff;
#ifndef NDEBUG
  char *name;
#endif

  c = (child_node *)arg;
  ret = (void *) -1;
  io_error = 0;
  status = 0;
  memset(&stderr_buff, 0, sizeof(buffer));

#ifndef NDEBUG
  print( DEBUG, "new child started. (name=%s, pid=%d)", c->handler->name, (int) c->pid );
#endif

  buff = malloc(STDOUT_BUFF_SIZE);
  if(!buff) {
    print( ERROR, "malloc: %s", strerror(errno));
    io_error = 1;
  }

  out_fd = (c->handler->have_stdout) ? c->stdout_fd : -1;
  err_fd = c->stderr_fd;

  while(buff && (out_fd >= 0 || err_fd >= 0)) {
    struct pollfd pfds[2];
    int nfd = 0, out_idx = -1, err_idx = -1, pr, i;

    if(out_fd >= 0) {
      out_idx = nfd;
      pfds[nfd].fd = out_fd;
      pfds[nfd].events = POLLIN;
      pfds[nfd].revents = 0;
      nfd++;
    }
    if(err_fd >= 0) {
      err_idx = nfd;
      pfds[nfd].fd = err_fd;
      pfds[nfd].events = POLLIN;
      pfds[nfd].revents = 0;
      nfd++;
    }

    pr = poll(pfds, nfd, -1);
    if(pr < 0) {
      if(errno == EINTR)
        continue;
      print( ERROR, "poll: %s", strerror(errno));
      io_error = 1;
      break;
    }

    for(i = 0; i < nfd; i++) {
      int count;
      int is_out = (i == out_idx);
      (void) err_idx;

      if(!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR)))
        continue;

      count = (int) read(pfds[i].fd, buff,
                         is_out ? STDOUT_BUFF_SIZE : STDERR_BUFF_SIZE);
      if(count > 0) {
        int r = is_out ? process_stdout_chunk(c, buff, count)
                       : process_stderr_chunk(c, &stderr_buff, buff, count);
        if(r)
          io_error = 1;
      } else if(count == 0) {
        if(is_out) out_fd = -1; else err_fd = -1;
      } else if(errno != EINTR && errno != EAGAIN) {
        print( ERROR, "read: %s", strerror(errno));
        io_error = 1;
        if(is_out) out_fd = -1; else err_fd = -1;
      }
    }
  }

  /* flush partial trailing lines instead of dropping them */
  if(buff && c->handler->have_stdout && c->handler->output_parser) {
    char *line;
    if(process_stdout_lines(c))
      io_error = 1;
    line = flush_partial_line(&(c->output_buff));
    if(line) {
      message *m = c->handler->output_parser(line);
      if(m) {
        m->head.id = c->id;
        m->head.seq = c->seq + 1;
        if(enqueue_message(&(c->conn->outcoming), m))
          free_message(m);
        else
          c->seq++;
      }
      free(line);
    }
  }
  {
    char *line;
    while((line = get_line_from_buffer(&stderr_buff))) {
      if(on_cmd_stderr(c, line))
        io_error = 1;
      free(line);
    }
    line = flush_partial_line(&stderr_buff);
    if(line) {
      if(on_cmd_stderr(c, line))
        io_error = 1;
      free(line);
    }
  }

  free(buff);
  release_buffer(&(c->output_buff));
  release_buffer(&stderr_buff);

  do {
    wait_res = waitpid(c->pid, &status, 0);
  } while(wait_res < 0 && errno == EINTR);

  pthread_mutex_lock(&(c->conn->children.control.mutex));
  c->exited = 1;
  pthread_mutex_unlock(&(c->conn->children.control.mutex));

  if(wait_res != c->pid) {
    print(ERROR, "waitpid: %s", strerror(errno));
    if(errno != ECHILD && c->pid > 0)
      kill(c->pid, SIGKILL);
  } else if(on_child_done(c, status)) {
    print(ERROR, "cannot notify child termination.");
  } else if(!io_error)
    ret = 0;

#ifdef NDEBUG
  send_to_graveyard(c->tid);
#else
  if(asprintf(&name, "%s(name=%s, pid=%d)", __func__, c->handler->name, (int) c->pid)<0) {
    print( ERROR, "asprintf: %s", strerror(errno) );
    name=NULL;
  }
  _send_to_graveyard(c->tid, name);
#endif

  pthread_mutex_lock(&(c->conn->children.control.mutex));
  list_del(&(c->conn->children.list), (node *)c);
  pthread_mutex_unlock(&(c->conn->children.control.mutex));

  pthread_cond_broadcast(&(c->conn->children.control.cond));

  if(c->stdout_fd >= 0)
    close(c->stdout_fd);
  if(c->stdin_fd >= 0)
    close(c->stdin_fd);
  if(c->stderr_fd >= 0)
    close(c->stderr_fd);

  free(c);

  return ret;
}

/**
 * @brief kill all connection's forked processes and wait childs to exit gracefully.
 * @param conn the owner of the children to stop
 */
void stop_children(conn_node *conn) {
  child_node *c;
  
  pthread_mutex_lock(&(conn->children.control.mutex));
  
  for(c=(child_node *)conn->children.list.head;c;c=(child_node *) c->next) {
    if(c->pid > 0 && !c->exited)
      kill(c->pid, CHILD_STOP_SIGNAL);
  }
  
  while(conn->children.list.head) {
    pthread_cond_wait(&(conn->children.control.cond), &(conn->children.control.mutex));
  }
  
  pthread_mutex_unlock(&(conn->children.control.mutex));
}


/**
 * @brief handle a received message for a child
 * @param conn the connection that sent @p m
 * @param m the received ::message
 * @returns 0 on success, -1 on error.
 */
int on_child_message(conn_node *conn, message *m) {
  child_node *c;

  if(!m || !m->data)
    return -1;
  int write_error, blind_error;
  
  write_error = blind_error = 0;
  
  pthread_mutex_lock(&(conn->children.control.mutex));
  
  for(c=(child_node *) conn->children.list.head;c && c->id != m->head.id; c=(child_node *) c->next);
  
  if(c) {
    if(c->handler->input_parser) {
      c->handler->input_parser(c, m);
    } else if(c->handler->have_stdin) {
      write_error = write_wrapper(c->stdin_fd, m->data, m->head.size);
    } else {
      blind_error = 1;
    }
  }
  
  pthread_mutex_unlock(&(conn->children.control.mutex));
  
  if(!c) {
    print( ERROR, "child #%u not found", m->head.id );
  } else if(write_error) {
    print( ERROR, "cannot send message to child #%u", m->head.id );
  } else if(blind_error) {
    print( ERROR, "received message for blind child #%u", m->head.id );
  } else {
    return 0;
  }
  
  return -1;
}
