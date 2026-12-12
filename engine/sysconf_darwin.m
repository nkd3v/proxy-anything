#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <libproc.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include "sysconf_darwin.h"

// One dynamic-store session for the life of the process. Values added with
// AddTemporaryValue vanish with the session, so a crash cannot leave DNS behind.
static SCDynamicStoreRef store(void) {
  static SCDynamicStoreRef s;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    s = SCDynamicStoreCreate(NULL, CFSTR("ProxyAnything"), NULL, NULL);
  });
  return s;
}

char *pa_sc_json(const char *key) {
  @autoreleasepool {
    if (!store()) return NULL;
    id value;
    if (key) {
      value = CFBridgingRelease(SCDynamicStoreCopyValue(store(), (__bridge CFStringRef) @(key)));
    } else {
      value = CFBridgingRelease(SCDynamicStoreCopyProxies(store()));
    }
    if (!value || ![NSJSONSerialization isValidJSONObject:value]) return NULL;
    NSData *data = [NSJSONSerialization dataWithJSONObject:value options:0 error:nil];
    if (!data) return NULL;
    char *out = malloc(data.length + 1);
    memcpy(out, data.bytes, data.length);
    out[data.length] = 0;
    return out;
  }
}

int pa_dns_install(const char *key, const char *server) {
  @autoreleasepool {
    if (!store()) return 0;
    NSDictionary *dns = @{
      @"ServerAddresses" : @[ @(server) ],
      // The empty domain matches every name. Order 1 sorts ahead of other VPNs'
      // catch-all resolvers (about 100000); their specific domains still win.
      @"SupplementalMatchDomains" : @[ @"" ],
      @"SupplementalMatchOrders" : @[ @1 ],
      @"SupplementalMatchDomainsNoSearch" : @1,
    };
    return SCDynamicStoreAddTemporaryValue(store(), (__bridge CFStringRef) @(key),
                                           (__bridge CFPropertyListRef)dns);
  }
}

void pa_dns_remove(const char *key) {
  @autoreleasepool {
    if (store()) SCDynamicStoreRemoveValue(store(), (__bridge CFStringRef) @(key));
  }
}

int pa_list_pids(int *pids, int max) { return proc_listallpids(pids, max * (int)sizeof(int)); }

int pa_pid_path(int pid, char *buf, int len) { return proc_pidpath(pid, buf, len); }

static void copy_addr(unsigned char out[16], const struct in_sockinfo *in, int remote) {
  if (in->insi_vflag & INI_IPV4) {
    const struct in_addr *a = remote ? &in->insi_faddr.ina_46.i46a_addr4 : &in->insi_laddr.ina_46.i46a_addr4;
    memset(out, 0, 10);
    out[10] = out[11] = 0xff;
    memcpy(out + 12, a, 4);
  } else {
    memcpy(out, remote ? &in->insi_faddr.ina_6 : &in->insi_laddr.ina_6, 16);
  }
}

int pa_scan_sockets(const int *pids, int n, pa_sock *out, int max) {
  int count = 0;
  for (int i = 0; i < n && count < max; i++) {
    int size = proc_pidinfo(pids[i], PROC_PIDLISTFDS, 0, NULL, 0);
    if (size <= 0) continue;
    size += 16 * (int)sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = malloc(size);
    size = proc_pidinfo(pids[i], PROC_PIDLISTFDS, 0, fds, size);
    for (int j = 0; j < size / (int)sizeof(*fds) && count < max; j++) {
      if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
      struct socket_fdinfo si;
      if (proc_pidfdinfo(pids[i], fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof si) <
          (int)sizeof si)
        continue;
      const struct in_sockinfo *in;
      int listening = 0, connected = 0;
      if (si.psi.soi_kind == SOCKINFO_TCP) {
        in = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
        listening = si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN;
        connected = si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_ESTABLISHED;
      } else if (si.psi.soi_kind == SOCKINFO_IN && si.psi.soi_protocol == IPPROTO_UDP) {
        in = &si.psi.soi_proto.pri_in;
        connected = in->insi_fport != 0;
      } else {
        continue;
      }
      if (in->insi_lport == 0) continue;
      out[count++] = (pa_sock){.pid = pids[i],
                               .udp = si.psi.soi_protocol == IPPROTO_UDP,
                               .listening = listening,
                               .connected = connected,
                               .port = ntohs((uint16_t)in->insi_lport)};
      copy_addr(out[count - 1].local, in, 0);
      copy_addr(out[count - 1].remote, in, 1);
    }
    free(fds);
  }
  return count;
}
