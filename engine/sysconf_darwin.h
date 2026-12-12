#pragma once

typedef struct {
  int pid;
  int udp;
  int listening;
  int port;
  int connected;              // TCP established, or UDP with a fixed peer
  unsigned char local[16];    // IPv4 as ::ffff:a.b.c.d
  unsigned char remote[16];
} pa_sock;

// JSON for a dynamic-store key, or the effective proxy settings when key is
// NULL. The caller frees the result.
char *pa_sc_json(const char *key);
int pa_dns_install(const char *key, const char *server);
void pa_dns_remove(const char *key);

int pa_list_pids(int *pids, int max);
int pa_pid_path(int pid, char *buf, int len);
int pa_scan_sockets(const int *pids, int n, pa_sock *out, int max);
