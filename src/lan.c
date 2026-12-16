#define _POSIX_C_SOURCE 200809L
#include "lan.h"
#include "lan_tls.h"
#include "transport.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

struct lan_server {
    int http_fd,https_fd,verbose;
    atomic_int stop,activate;
    pthread_t thread;
    struct lan_tls *tls;
    char response[384],sn[128];
    size_t response_len;
};
static int listen_socket(const char *ip,unsigned port) {
    int fd=socket(AF_INET,SOCK_STREAM,0),one=1;
    if(fd<0) return -1;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons((uint16_t)port)};
    if(inet_pton(AF_INET,ip,&addr.sin_addr)!=1) { errno=EINVAL;goto fail; }
    if(setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one) ||
       bind(fd,(void *)&addr,sizeof addr) || listen(fd,8) ||
       fcntl(fd,F_SETFL,O_NONBLOCK)) goto fail;
    return fd;
fail: {
    int saved=errno;close(fd);errno=saved;return -1;
    }
}
static int bridge_ip(const char *iface,char ip[16]) {
    struct ifreq q={0};int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd<0) return -1;
    if(strlen(iface)>=IFNAMSIZ) { close(fd);errno=EINVAL;return -1; }
    memcpy(q.ifr_name,iface,strlen(iface)+1);
    int r=ioctl(fd,SIOCGIFADDR,&q);close(fd);
    if(r) return -1;
    struct sockaddr_in *addr=(void *)&q.ifr_addr;
    return inet_ntop(AF_INET,&addr->sin_addr,ip,16)?0:-1;
}
static int wait_socket(int fd,short events,uint64_t end) {
    for(;;) {
        uint64_t now=monotonic_ms();if(now>=end) return 0;
        struct pollfd p={.fd=fd,.events=events};
        int r=poll(&p,1,(int)(end-now));
        if(r<0 && errno==EINTR) continue;
        return r>0 && (p.revents&events)?1:0;
    }
}
static int write_plain(int fd,const char *p,size_t n,uint64_t end) {
    while(n) {
        if(!wait_socket(fd,POLLOUT,end)) return -1;
        ssize_t k=send(fd,p,n,MSG_NOSIGNAL);
        if(k<0 && (errno==EAGAIN||errno==EINTR)) continue;
        if(k<=0) return -1;
        p+=k;n-=(size_t)k;
    }
    return 0;
}
static int unhex(char c) {
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    if(c>='A'&&c<='F') return c-'A'+10;
    return -1;
}
static int query_sn(const char *target,char out[128]) {
    const char *q=strchr(target,'?');
    if(!q) return -1;
    q++;
    while(*q) {
        const char *end=strchr(q,'&');if(!end) end=q+strlen(q);
        if(end-q>=3 && !memcmp(q,"sn=",3)) {
            size_t len=0;
            for(const char *p=q+3;p<end;p++) {
                unsigned char c=(unsigned char)*p;
                if(c=='%') {
                    if(end-p<3||unhex(p[1])<0||unhex(p[2])<0) return -1;
                    c=(unsigned char)((unhex(p[1])<<4)|unhex(p[2]));p+=2;
                } else if(c=='+') c=' ';
                if(!c||c<' '||c==127||len==127) return -1;
                out[len++]=(char)c;
            }
            out[len]=0;return len?0:-1;
        }
        q=*end?end+1:end;
    }
    return -1;
}
static void handle(struct lan_server *s,int fd,int https) {
    struct lan_tls_conn *tls=NULL;
    uint64_t end=monotonic_ms()+2000;
    if(fcntl(fd,F_SETFL,O_NONBLOCK)) return;
    if(https) { tls=lan_tls_accept(s->tls,fd);if(!tls) return; }
    char request[1024];size_t used=0;
    while(used<sizeof request-1 && !atomic_load(&s->stop)) {
        int k;
        if(tls) k=lan_tls_read(tls,request+used,sizeof request-1-used);
        else {
            if(!wait_socket(fd,POLLIN,end)) break;
            k=(int)recv(fd,request+used,sizeof request-1-used,0);
            if(k<0 && (errno==EAGAIN||errno==EINTR)) continue;
        }
        if(k<=0) break;
        used+=(size_t)k;request[used]=0;
        if(strstr(request,"\r\n\r\n")) break;
    }
    static const char bad[]="HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
    static const char missing[]="HTTP/1.1 404 NOT FOUND\r\nConnection: close\r\n\r\n";
    const char *reply=bad;size_t len=sizeof bad-1;
    char target[512],sn[128];
    if(used && !memchr(request,0,used) && strstr(request,"\r\n\r\n") &&
       !strncmp(request,"GET ",4)) {
        const char *end_target=strchr(request+4,' ');
        if(end_target && end_target-request-4<(int)sizeof target &&
           !strncmp(end_target," HTTP/1.",8)) {
            size_t n=(size_t)(end_target-request-4);
            memcpy(target,request+4,n);target[n]=0;
            if(!strncmp(target,"/router",7)) {
                reply=s->response;len=s->response_len;
                if(s->verbose) fprintf(stderr,"LAN discovery request (%s)\n",https?"HTTPS":"HTTP");
            } else if(!strncmp(target,"/activate",9)) {
                if(query_sn(target,sn)) { reply=missing;len=sizeof missing-1; }
                else if(!strcmp(sn,s->sn)) {
                    reply=s->response;len=s->response_len;
                    atomic_store(&s->activate,1);
                    fprintf(stderr,"LAN activation received for router SN\n");
                }
            } else { reply=missing;len=sizeof missing-1; }
        }
    }
    if(tls) { lan_tls_write(tls,reply,len);lan_tls_conn_free(tls); }
    else write_plain(fd,reply,len,end);
}
static void *serve(void *v) {
    struct lan_server *s=v;
    while(!atomic_load(&s->stop)) {
        struct pollfd p[2]={{.fd=s->http_fd,.events=POLLIN},{.fd=s->https_fd,.events=POLLIN}};
        int r=poll(p,2,200);
        if(r<=0) continue;
        for(unsigned i=0;i<2;i++) if(p[i].revents&POLLIN) {
            int fd=accept(p[i].fd,NULL,NULL);
            if(fd>=0) { handle(s,fd,i==1);close(fd); }
        }
    }
    return NULL;
}
struct lan_server *lan_start(const char *iface,const char *listen_ip,unsigned http_port,
                            unsigned https_port,const char *type,const char *sn,
                            const char *model,int verbose) {
    if(!http_port && !https_port) return NULL;
    char ip[16];
    if(*listen_ip) {
        if(strlen(listen_ip)>=sizeof ip) { errno=EINVAL;return NULL; }
        memcpy(ip,listen_ip,strlen(listen_ip)+1);
    } else if(bridge_ip(iface,ip)) return NULL;
    struct lan_server *s=calloc(1,sizeof *s);if(!s) return NULL;
    s->http_fd=s->https_fd=-1;s->verbose=verbose;
    if(strlen(sn)>=sizeof s->sn) { errno=EINVAL;goto fail; }
    memcpy(s->sn,sn,strlen(sn)+1);
    int n=snprintf(s->response,sizeof s->response,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ntype:%s\r\nsn:%s\r\nmodel:%s\r\n",
        type,sn,model);
    if(n<0||n>=(int)sizeof s->response) { errno=EOVERFLOW;goto fail; }
    s->response_len=(size_t)n;
    if(http_port && (s->http_fd=listen_socket(ip,http_port))<0) goto fail;
    if(https_port) {
        s->tls=lan_tls_create();if(!s->tls) goto fail;
        if((s->https_fd=listen_socket(ip,https_port))<0) goto fail;
    }
    pthread_attr_t attr;pthread_attr_init(&attr);pthread_attr_setstacksize(&attr,65536);
    int r=pthread_create(&s->thread,&attr,serve,s);pthread_attr_destroy(&attr);
    if(r) { errno=r;goto fail; }
    fprintf(stderr,"LAN discovery listening on %s HTTP:%u HTTPS:%u\n",ip,http_port,https_port);
    return s;
fail: {
    int saved=errno;
    if(s->http_fd>=0) close(s->http_fd);
    if(s->https_fd>=0) close(s->https_fd);
    lan_tls_free(s->tls);free(s);errno=saved;return NULL;
    }
}
int lan_take_activation(struct lan_server *s) {
    return s?atomic_exchange(&s->activate,0):0;
}
void lan_stop(struct lan_server *s) {
    if(!s) return;
    atomic_store(&s->stop,1);pthread_join(s->thread,NULL);
    if(s->http_fd>=0) close(s->http_fd);
    if(s->https_fd>=0) close(s->https_fd);
    lan_tls_free(s->tls);free(s);
}
