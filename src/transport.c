#define _POSIX_C_SOURCE 200809L
#include "transport.h"
#include <bearssl.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "trust.h"

struct transport {
    int fd, plain;
    br_ssl_client_context ssl;
    br_x509_minimal_context x509;
    br_x509_decoder_context decoder;
    br_x509_trust_anchor anchor;
    unsigned char input[BR_SSL_BUFSIZE_INPUT], output[2048];
    unsigned char dn[512];
    size_t dnlen;
    int dnerror;
};
uint64_t monotonic_ms(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*1000 + (unsigned)t.tv_nsec/1000000;
}
static int waitfd(int fd, short events, uint64_t deadline) {
    struct pollfd p={.fd=fd,.events=events};
    for (;;) {
        uint64_t now=monotonic_ms();
        if(now>=deadline) return 0;
        int ms=(int)(deadline-now),r=poll(&p,1,ms);
        if(r<0 && errno==EINTR) continue;
        if(r<=0) return r;
        if(p.revents & (POLLNVAL|POLLERR)) { errno=EIO; return -1; }
        return p.revents;
    }
}
static int connect_host(const char *host,const char *port) {
    struct addrinfo hints={.ai_socktype=SOCK_STREAM},*list=NULL;
    int rc=getaddrinfo(host,port,&hints,&list),fd=-1;
    if(rc) { fprintf(stderr,"DNS: %s\n",gai_strerror(rc)); return -1; }
    for(struct addrinfo *a=list;a;a=a->ai_next) {
        fd=socket(a->ai_family,a->ai_socktype,a->ai_protocol);
        if(fd<0) continue;
        if(fcntl(fd,F_SETFL,O_NONBLOCK)<0) { close(fd);fd=-1;continue; }
        rc=connect(fd,a->ai_addr,a->ai_addrlen);
        if(rc<0 && errno==EINPROGRESS) {
            rc=waitfd(fd,POLLOUT,monotonic_ms()+10000);
            if(rc>0) {
                socklen_t n=sizeof rc;
                if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&rc,&n)<0) rc=errno;
                if(rc) { errno=rc;rc=-1; }
            } else rc=-1;
        }
        if(rc>=0) {
            int one=1;
            setsockopt(fd,SOL_SOCKET,SO_KEEPALIVE,&one,sizeof one);
            setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one);
            break;
        }
        close(fd);fd=-1;
    }
    freeaddrinfo(list); return fd;
}
static void append_dn(void *v,const void *p,size_t n) {
    struct transport *t=v;
    if(n>sizeof t->dn-t->dnlen) { t->dnerror=1;return; }
    memcpy(t->dn+t->dnlen,p,n);t->dnlen+=n;
}
static int load_anchor(struct transport *t,const char *path) {
    unsigned char der[4096]; FILE *f=fopen(path,"rb");
    if(!f) return -1;
    size_t n=fread(der,1,sizeof der,f); int extra=fgetc(f); fclose(f);
    if(!n||extra!=EOF) { errno=EINVAL;return -1; }
    br_x509_decoder_init(&t->decoder,append_dn,t);
    br_x509_decoder_push(&t->decoder,der,n);
    br_x509_pkey *k=br_x509_decoder_get_pkey(&t->decoder);
    if(!k||t->dnerror||!br_x509_decoder_isCA(&t->decoder)) { errno=EINVAL;return -1; }
    t->anchor=(br_x509_trust_anchor){.dn={t->dn,t->dnlen},.flags=BR_X509_TA_CA,.pkey=*k};
    return 0;
}
static void tls_profile(struct transport *t) {
    /* The inspected UU endpoints support these TLS 1.2 forward-secret suites.
       Keep RSA/ECDSA certificate verification while avoiding legacy ciphers. */
    static const uint16_t suites[]={
        BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    };
    br_ssl_client_zero(&t->ssl);
    br_ssl_engine_set_versions(&t->ssl.eng,BR_TLS12,BR_TLS12);
    br_x509_minimal_init(&t->x509,&br_sha256_vtable,&t->anchor,1);
    br_ssl_engine_set_suites(&t->ssl.eng,suites,sizeof suites/sizeof suites[0]);
    br_ssl_engine_set_default_rsavrfy(&t->ssl.eng);
    br_ssl_engine_set_default_ecdsa(&t->ssl.eng);
    br_x509_minimal_set_rsa(&t->x509,br_ssl_engine_get_rsavrfy(&t->ssl.eng));
    br_x509_minimal_set_ecdsa(&t->x509,br_ssl_engine_get_ec(&t->ssl.eng),
                            br_ssl_engine_get_ecdsa(&t->ssl.eng));
    br_ssl_engine_set_hash(&t->ssl.eng,br_sha256_ID,&br_sha256_vtable);
    br_ssl_engine_set_hash(&t->ssl.eng,br_sha384_ID,&br_sha384_vtable);
    br_ssl_engine_set_hash(&t->ssl.eng,br_sha512_ID,&br_sha512_vtable);
    br_x509_minimal_set_hash(&t->x509,br_sha256_ID,&br_sha256_vtable);
    br_x509_minimal_set_hash(&t->x509,br_sha384_ID,&br_sha384_vtable);
    br_x509_minimal_set_hash(&t->x509,br_sha512_ID,&br_sha512_vtable);
    br_ssl_engine_set_x509(&t->ssl.eng,&t->x509.vtable);
    br_ssl_engine_set_prf_sha256(&t->ssl.eng,&br_tls12_sha256_prf);
    br_ssl_engine_set_default_aes_gcm(&t->ssl.eng);
}
/* Drive TLS records without treating an idle socket as a TLS failure. */
static int pump(struct transport *t,uint64_t deadline) {
    unsigned state=br_ssl_engine_current_state(&t->ssl.eng);
    if(state&BR_SSL_CLOSED) { errno=ECONNRESET;return -1; }
    short events=0;
    if(state&BR_SSL_SENDREC) events|=POLLOUT;
    if(state&BR_SSL_RECVREC) events|=POLLIN;
    if(!events) { errno=EPROTO;return -1; }
    int r=waitfd(t->fd,events,deadline);
    if(r<=0) return r;
    size_t n; unsigned char *p; ssize_t k;
    if((r&POLLOUT)&&(state&BR_SSL_SENDREC)) {
        p=br_ssl_engine_sendrec_buf(&t->ssl.eng,&n);
        k=send(t->fd,p,n,0);
        if(k>0) { br_ssl_engine_sendrec_ack(&t->ssl.eng,(size_t)k);return 1; }
        if(k<0 && (errno==EAGAIN||errno==EINTR)) return 1;
        return -1;
    }
    if((r&(POLLIN|POLLHUP))&&(state&BR_SSL_RECVREC)) {
        p=br_ssl_engine_recvrec_buf(&t->ssl.eng,&n);
        k=recv(t->fd,p,n,0);
        if(k>0) { br_ssl_engine_recvrec_ack(&t->ssl.eng,(size_t)k);return 1; }
        if(k<0 && (errno==EAGAIN||errno==EINTR)) return 1;
        return -1;
    }
    if(r&POLLHUP) { errno=ECONNRESET;return -1; }
    return 1;
}
struct transport *transport_open(const char *host,const char *port,const char *ca,int plain) {
    struct transport *t=calloc(1,sizeof *t);
    if(!t) return NULL;
    t->fd=-1;t->plain=plain;t->anchor=builtin_root;
    if(ca && *ca && load_anchor(t,ca)) {
        fprintf(stderr,"Cannot load CA certificate %s: %s\n",ca,strerror(errno));
        transport_close(t);return NULL;
    }
    t->fd=connect_host(host,port);
    if(t->fd<0) { transport_close(t);return NULL; }
    if(plain) return t;
    tls_profile(t);
    br_ssl_engine_set_buffers_bidi(&t->ssl.eng,t->input,sizeof t->input,t->output,sizeof t->output);
    if(!br_ssl_client_reset(&t->ssl,host,0)) { transport_close(t);return NULL; }
    uint64_t deadline=monotonic_ms()+15000;
    while(!(br_ssl_engine_current_state(&t->ssl.eng)&BR_SSL_SENDAPP)) {
        if(pump(t,deadline)<=0) {
            fprintf(stderr,"TLS handshake failed (BearSSL %d)\n",br_ssl_engine_last_error(&t->ssl.eng));
            transport_close(t);return NULL;
        }
    }
    return t;
}
int transport_read(struct transport *t,void *dst,size_t n,unsigned ms) {
    if(!n) return 0;
    uint64_t deadline=monotonic_ms()+ms;
    if(t->plain) {
        int r=waitfd(t->fd,POLLIN,deadline);
        if(r<=0) return r;
        ssize_t k=recv(t->fd,dst,n,0);
        return k>0?(int)k:-1;
    }
    for(;;) {
        unsigned state=br_ssl_engine_current_state(&t->ssl.eng);
        if(state&BR_SSL_RECVAPP) {
            size_t k;unsigned char *p=br_ssl_engine_recvapp_buf(&t->ssl.eng,&k);
            if(k>n) k=n;memcpy(dst,p,k);br_ssl_engine_recvapp_ack(&t->ssl.eng,k);return (int)k;
        }
        int r=pump(t,deadline);
        if(r<=0) return r;
    }
}
int transport_exact(void *v,void *dst,size_t n) {
    struct transport *t=v;unsigned char *p=dst;
    uint64_t end=monotonic_ms()+15000;
    while(n) {
        uint64_t now=monotonic_ms();if(now>=end) { errno=ETIMEDOUT;return -1; }
        int r=transport_read(t,p,n,(unsigned)(end-now));
        if(r<=0) return -1;p+=r;n-=(size_t)r;
    }
    return 0;
}
int transport_write(struct transport *t,const void *v,size_t n) {
    const unsigned char *p=v;uint64_t end=monotonic_ms()+15000;
    while(n) {
        size_t k;
        if(t->plain) {
            if(waitfd(t->fd,POLLOUT,end)<=0) return -1;
            ssize_t r=send(t->fd,p,n,0);
            if(r<=0) return -1;k=(size_t)r;
        } else {
            unsigned state=br_ssl_engine_current_state(&t->ssl.eng);
            if(!(state&BR_SSL_SENDAPP)) { if(pump(t,end)<=0) return -1;continue; }
            unsigned char *q=br_ssl_engine_sendapp_buf(&t->ssl.eng,&k);
            if(k>n) k=n;memcpy(q,p,k);br_ssl_engine_sendapp_ack(&t->ssl.eng,k);
        }
        p+=k;n-=k;
    }
    if(!t->plain) {
        br_ssl_engine_flush(&t->ssl.eng,0);
        while(br_ssl_engine_current_state(&t->ssl.eng)&BR_SSL_SENDREC)
            if(pump(t,end)<=0) return -1;
        if(br_ssl_engine_current_state(&t->ssl.eng)&BR_SSL_CLOSED) return -1;
    }
    return 0;
}
void transport_close(struct transport *t) {
    if(!t) return;
    if(t->fd>=0) close(t->fd);
    free(t);
}
