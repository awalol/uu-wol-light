#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "wol.h"
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int hex(char c) {
    if (c>='0' && c<='9') return c-'0';
    if (c>='a' && c<='f') return c-'a'+10;
    if (c>='A' && c<='F') return c-'A'+10;
    return -1;
}
int mac_parse(const char *s, uint8_t a[6]) {
    if (strlen(s)!=17) return -1;
    for(unsigned i=0;i<6;i++) {
        int h=hex(s[i*3]),l=hex(s[i*3+1]);
        if(h<0||l<0||(i<5 && s[i*3+2]!=':')) return -1;
        a[i]=(uint8_t)((h<<4)|l);
    }
    if ((a[0]&1) || !(a[0]|a[1]|a[2]|a[3]|a[4]|a[5])) return -1;
    return 0;
}
void mac_format(const uint8_t a[6], char s[18]) {
    snprintf(s,18,"%02x:%02x:%02x:%02x:%02x:%02x",a[0],a[1],a[2],a[3],a[4],a[5]);
}
void wol_packet(const uint8_t a[6], uint8_t p[102]) {
    memset(p,255,6);
    for(unsigned i=0;i<16;i++) memcpy(p+6+i*6,a,6);
}
int interface_mac(const char *name, uint8_t mac[6]) {
    struct ifreq q={0}; int fd=socket(AF_INET,SOCK_DGRAM,0),r;
    if(fd<0) return -1;
    if(strlen(name)>=IFNAMSIZ) { close(fd); errno=ENAMETOOLONG; return -1; }
    memcpy(q.ifr_name,name,strlen(name)+1);
    r=ioctl(fd,SIOCGIFHWADDR,&q);
    if(!r) memcpy(mac,q.ifr_hwaddr.sa_data,6);
    close(fd); return r;
}
int wol_send(const char *iface, const char *text, const char *broadcast, unsigned port) {
    uint8_t mac[6],p[102],frame[116],source[6]; int one=1,ok=0,saved=0;
    if(mac_parse(text,mac)||!port||port>65535) { errno=EINVAL; return -1; }
    wol_packet(mac,p);
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd>=0) {
        struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons((uint16_t)port)};
        if(inet_pton(AF_INET,broadcast,&dst.sin_addr)!=1) {
            close(fd); errno=EINVAL; return -1;
        }
        if(setsockopt(fd,SOL_SOCKET,SO_BROADCAST,&one,sizeof one)==0 &&
           (!*iface || setsockopt(fd,SOL_SOCKET,SO_BINDTODEVICE,iface,strlen(iface)+1)==0) &&
           sendto(fd,p,sizeof p,0,(void*)&dst,sizeof dst)==sizeof p) ok=1;
        saved=errno; close(fd);
    } else saved=errno;
    /* Match the original module's L2 fallback, independent of ARP/IP state. */
    if (*iface && interface_mac(iface,source)==0) {
        unsigned index=if_nametoindex(iface);
        fd=socket(AF_PACKET,SOCK_RAW,htons(0x0842));
        if(fd>=0 && index) {
            struct sockaddr_ll dst={.sll_family=AF_PACKET,.sll_protocol=htons(0x0842),
                                    .sll_ifindex=(int)index,.sll_halen=6};
            memset(dst.sll_addr,255,6); memset(frame,255,6); memcpy(frame+6,source,6);
            frame[12]=8; frame[13]=0x42; memcpy(frame+14,p,sizeof p);
            if(sendto(fd,frame,sizeof frame,0,(void*)&dst,sizeof dst)==sizeof frame) ok=1;
        }
        if(fd>=0) close(fd);
    }
    if(ok) return 0;
    errno=saved ? saved : EIO; return -1;
}
