#define _POSIX_C_SOURCE 200809L
#include "pb.h"
#include "wol.h"
#include "transport.h"
#include "lan.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef UU_PLUGIN_TYPE
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define UU_PLUGIN_TYPE "openwrt-mipseb"
#else
#define UU_PLUGIN_TYPE "openwrt-mipsel"
#endif
#endif
#define MAX_DEVICES 32
#define MAX_FRAME 1048576
#define PROTOCOL_VERSION "v14.14.4"
struct device { char mac[18],ip[16],name[64]; int online; };
struct config {
    char iface[IF_NAMESIZE],sn[128],type[48],model[64],hostname[64];
    char host[128],port[8],broadcast[16],ca[256],state[256],listen_ip[16];
    unsigned wol_port,heartbeat,retry,http_port,https_port;
    struct lan_server *lan;
    int plain,once,verbose;
    struct device devices[MAX_DEVICES]; size_t count;
};
struct session {
    struct config *cfg; struct transport *t;
    uint64_t sequence,heartbeat_at,devices_at;
    int bound,logged_in,connect_sent;
};
struct incoming {
    char mid[128],other[128];
    uint8_t device[512]; size_t device_len;
    int bound;
};
static volatile sig_atomic_t stopping;
static void on_signal(int n) { (void)n;stopping=1; }
static int copy(char *d,size_t n,const char *s) {
    if(strlen(s)>=n) return -1;memcpy(d,s,strlen(s)+1);return 0;
}
static void mid(struct session *s,char out[32]) {
    snprintf(out,32,"%016llx",(unsigned long long)++s->sequence);
}
static int add_device(struct config *c,const char *arg) {
    char line[256],*save=NULL,*mac,*ip,*name;uint8_t a[6];
    if(copy(line,sizeof line,arg)) return -1;
    mac=strtok_r(line,",",&save);ip=strtok_r(NULL,",",&save);name=strtok_r(NULL,",",&save);
    if(!mac||mac_parse(mac,a)) return -1;
    char canonical[18];mac_format(a,canonical);
    size_t i;
    for(i=0;i<c->count;i++) if(!strcmp(c->devices[i].mac,canonical)) break;
    if(i==c->count) { if(i==MAX_DEVICES) return -1;c->count++; }
    struct device *d=&c->devices[i];copy(d->mac,sizeof d->mac,canonical);
    if(ip && strcmp(ip,"-")) {
        struct in_addr addr;
        if(inet_pton(AF_INET,ip,&addr)!=1 || copy(d->ip,sizeof d->ip,ip)) return -1;
    }
    if(name && copy(d->name,sizeof d->name,name)) return -1;
    return 0;
}
static int option(struct config *c,const char *key,const char *value) {
#define TEXT(k,m) if(!strcmp(key,k)) return copy(c->m,sizeof c->m,value)
    TEXT("interface",iface);TEXT("sn",sn);TEXT("type",type);TEXT("model",model);
    TEXT("host",host);TEXT("port",port);TEXT("broadcast",broadcast);TEXT("ca",ca);
    TEXT("state",state);TEXT("hostname",hostname);
    TEXT("listen_ip",listen_ip);
#undef TEXT
    if(!strcmp(key,"device")) return add_device(c,value);
    char *end;unsigned long n=strtoul(value,&end,10);
    if(!*value||*end) return -1;
    if(!strcmp(key,"wol_port") && n>0 && n<=65535) { c->wol_port=(unsigned)n;return 0; }
    if(!strcmp(key,"heartbeat") && n>=2 && n<=300) { c->heartbeat=(unsigned)n;return 0; }
    if(!strcmp(key,"retry") && n>=2 && n<=3600) { c->retry=(unsigned)n;return 0; }
    if(!strcmp(key,"http_port") && n<=65535) { c->http_port=(unsigned)n;return 0; }
    if(!strcmp(key,"https_port") && n<=65535) { c->https_port=(unsigned)n;return 0; }
    return -1;
}
static int load_config(struct config *c,const char *path) {
    FILE *f=fopen(path,"r");char line[512];unsigned number=0;
    if(!f) return -1;
    while(fgets(line,sizeof line,f)) {
        number++;size_t n=strlen(line);
        if(n && line[n-1]!='\n' && !feof(f)) { fclose(f);errno=EOVERFLOW;return -1; }
        while(n && isspace((unsigned char)line[n-1])) line[--n]=0;
        char *p=line;while(isspace((unsigned char)*p)) p++;
        if(!*p||*p=='#') continue;
        char *eq=strchr(p,'=');
        if(!eq) goto invalid;
        *eq=0;
        if(option(c,p,eq+1)) goto invalid;
    }
    int failed=ferror(f);fclose(f);return failed?-1:0;
invalid:
    fprintf(stderr,"%s:%u: invalid configuration\n",path,number);fclose(f);errno=EINVAL;return -1;
}
static int legacy_sn(struct config *c) {
    static const char *paths[]={"/usr/sbin/uu/.sn","/tmp/uu/.sn"};
    for(size_t i=0;i<sizeof paths/sizeof paths[0];i++) {
        FILE *f=fopen(paths[i],"r");
        if(!f) continue;
        char value[128];
        int ok=fgets(value,sizeof value,f)!=NULL;fclose(f);
        if(!ok) continue;
        value[strcspn(value,"\r\n")]=0;
        if(strlen(value)<6) continue;
        ok=1;
        for(const char *p=value;*p;p++)
            if(!isalnum((unsigned char)*p)&&!strchr(":._-#",*p)) ok=0;
        if(ok && copy(c->sn,sizeof c->sn,value)==0) return 0;
    }
    return -1;
}
static void state(struct session *s,const char *what) {
    struct config *c=s->cfg;
    fprintf(stderr,"%s: sn=%s bound=%d\n",what,c->sn,s->bound);
    if(!*c->state) return;
    char temp[300];
    if(snprintf(temp,sizeof temp,"%s.tmp.%ld",c->state,(long)getpid())>=(int)sizeof temp) return;
    FILE *f=fopen(temp,"w");
    if(!f) return;
    fprintf(f,"state=%s\nsn=%s\nbound=%d\npid=%ld\nupdated=%lld\n",
            what,c->sn,s->bound,(long)getpid(),(long long)time(NULL));
    if(fclose(f)==0) { if(rename(temp,c->state)) unlink(temp); } else unlink(temp);
}
static void discover(struct config *c) {
    FILE *f;char line[512],mac[32],ip[32],name[128],iface[32];
    for(size_t i=0;i<c->count;i++) c->devices[i].online=0;
    f=fopen("/tmp/dhcp.leases","r");
    if(f) {
        while(fgets(line,sizeof line,f)) {
            unsigned long expiry;
            if(sscanf(line,"%lu %31s %31s %127s",&expiry,mac,ip,name)!=4) continue;
            char arg[256];snprintf(arg,sizeof arg,"%s,%s,%s",mac,ip,strcmp(name,"*")?name:"");
            add_device(c,arg);
        }
        fclose(f);
    }
    f=fopen("/proc/net/arp","r");
    if(f) {
        while(fgets(line,sizeof line,f)) {
            unsigned flags;
            if(sscanf(line,"%31s %*s %x %31s %*s %31s",ip,&flags,mac,iface)!=4 ||
               !(flags&2) || strcmp(iface,c->iface)) continue;
            uint8_t a[6];if(mac_parse(mac,a)) continue;mac_format(a,mac);
            char arg[128];snprintf(arg,sizeof arg,"%s,%s",mac,ip);
            if(add_device(c,arg)) continue;
            for(size_t i=0;i<c->count;i++) if(!strcmp(c->devices[i].mac,mac)) c->devices[i].online=1;
        }
        fclose(f);
    }
}
static int send_message(struct session *s,unsigned cmd,struct pb_out *b) {
    uint32_t header[2]={htonl((uint32_t)b->len+4),htonl(cmd)};
    if(b->error || b->len>MAX_FRAME-4) { errno=EOVERFLOW;return -1; }
    if(s->cfg->verbose) fprintf(stderr,"TX command=%u bytes=%zu\n",cmd,b->len);
    if(transport_write(s->t,header,sizeof header)) return -1;
    return transport_write(s->t,b->p,b->len);
}
static int check_bound(struct session *s) {
    uint8_t data[512];struct pb_out b;char id[32];mid(s,id);pb_init(&b,data,sizeof data);
    pb_string(&b,1,id);pb_string(&b,2,s->cfg->type);pb_string(&b,3,s->cfg->sn);
    pb_string(&b,4,s->cfg->model);pb_string(&b,6,PROTOCOL_VERSION);
    return send_message(s,0x24,&b);
}
static int connect_message(struct session *s) {
    uint8_t data[1024];struct pb_out b;char id[32];mid(s,id);pb_init(&b,data,sizeof data);
    pb_string(&b,1,id);pb_string(&b,2,s->cfg->type);pb_string(&b,3,s->cfg->sn);
    pb_string(&b,4,PROTOCOL_VERSION);pb_string(&b,5,s->cfg->hostname);
    pb_string(&b,6,s->cfg->model);pb_uint(&b,7,0);pb_string(&b,8,"");
    pb_string(&b,9,"");pb_string(&b,10,"");
    pb_string(&b,14,UU_PLUGIN_TYPE);pb_string(&b,15,"");pb_string(&b,16,"");
    /* Optional acceleration/diagnostic fields are absent in this WOL client. */
    pb_string(&b,17,"");pb_uint(&b,18,0);pb_string(&b,20,"");
    s->connect_sent=1;return send_message(s,2,&b);
}
static void timestamp(struct pb_out *b) {
    struct timespec now;clock_gettime(CLOCK_REALTIME,&now);
    pb_uint(b,1,(uint64_t)now.tv_sec);pb_uint(b,2,(uint64_t)now.tv_nsec/1000);
}
static int echo(struct session *s) {
    uint8_t data[512],ts[32];struct pb_out b,t;char id[32];mid(s,id);
    pb_init(&b,data,sizeof data);pb_init(&t,ts,sizeof ts);timestamp(&t);
    pb_string(&b,1,id);pb_string(&b,2,"Hello world");pb_string(&b,3,s->cfg->type);
    pb_string(&b,4,s->cfg->sn);pb_bytes(&b,5,ts,t.len);
    return send_message(s,0,&b);
}
static int device_list(struct session *s) {
    uint8_t data[8192],one[256],ts[32];struct pb_out b,d,t;char id[32];mid(s,id);
    discover(s->cfg);pb_init(&b,data,sizeof data);pb_init(&t,ts,sizeof ts);timestamp(&t);
    pb_string(&b,1,id);
    for(size_t i=0;i<s->cfg->count;i++) {
        struct device *dev=&s->cfg->devices[i];pb_init(&d,one,sizeof one);
        /* Original DeviceList applies ntohl() to the numeric IPv4 before
           writing Device field 1 (0045fa7c -> 0045ff8c). */
        struct in_addr ip;
        if(*dev->ip && inet_pton(AF_INET,dev->ip,&ip)==1) pb_uint(&d,1,ntohl(ip.s_addr));
        pb_string(&d,2,dev->mac);pb_string(&d,3,*dev->name?dev->name:dev->mac);
        if(*dev->ip) pb_string(&d,4,dev->ip);
        /* This client never reports an active acceleration session. */
        pb_uint(&d,5,0);
        if(d.error) return -1;
        pb_bytes(&b,2,d.p,d.len);
    }
    pb_bytes(&b,3,ts,t.len);pb_string(&b,4,s->cfg->sn);pb_string(&b,5,s->cfg->type);
    return send_message(s,4,&b);
}
static int read_string(struct pb_in *b,struct pb_field *f,char *p,size_t cap) {
    if(f->wire!=2 || f->len>=cap) { b->error=1;return -1; }
    if(pb_take(b,p,f->len)) return -1;
    if(memchr(p,0,f->len)) { b->error=1;return -1; }
    p[f->len]=0;return 0;
}
static int parse_message(struct pb_in *b,unsigned cmd,struct incoming *m) {
    struct pb_field f;int r;*m=(struct incoming){.bound=-1};
    while((r=pb_next(b,&f))>0) {
        if(f.number==1 && f.wire==2) {
            if(read_string(b,&f,m->mid,sizeof m->mid)) return -1;
        } else if(cmd==0x32 && f.number==2 && f.wire==2) {
            if(f.len>sizeof m->device || pb_take(b,m->device,f.len)) return -1;
            m->device_len=f.len;
        } else if(((cmd==0x25 && f.number==2)||(cmd==0x10 && f.number==11)) && f.wire==0) {
            m->bound=f.value!=0;
        } else if(cmd==3 && f.number==3 && f.wire==2) {
            if(read_string(b,&f,m->other,sizeof m->other)) return -1;
        } else if(f.wire!=0 && pb_skip(b,f.len)) return -1;
    }
    return r<0?-1:0;
}
static int wol_request(struct session *s,struct incoming *m) {
    struct pb_memory memory={m->device,m->device_len};
    struct pb_in in={pb_memory_read,&memory,m->device_len,0};struct pb_field f;
    char mac[32]="",ip[128]="";int r,ok=0;uint8_t a[6];
    if(!*m->mid || !m->device_len) { errno=EPROTO;return -1; }
    while((r=pb_next(&in,&f))>0) {
        if(f.number==2 && f.wire==2) { if(read_string(&in,&f,mac,sizeof mac)) return -1; }
        else if(f.number==4 && f.wire==2) { if(read_string(&in,&f,ip,sizeof ip)) return -1; }
        else if(f.wire!=0 && pb_skip(&in,f.len)) return -1;
    }
    if(r<0 || mac_parse(mac,a)) { errno=EPROTO;return -1; }
    if(s->bound && s->logged_in)
        ok=wol_send(s->cfg->iface,mac,s->cfg->broadcast,s->cfg->wol_port)==0;
    fprintf(stderr,"WOL mac=%s success=%d\n",mac,ok);
    uint8_t data[512],dev[256];struct pb_out b,d;pb_init(&b,data,sizeof data);pb_init(&d,dev,sizeof dev);
    pb_string(&d,2,mac);pb_string(&d,4,ip);
    pb_string(&b,1,m->mid);pb_string(&b,2,s->cfg->type);pb_string(&b,3,s->cfg->sn);
    pb_bytes(&b,4,d.p,d.len);pb_uint(&b,5,(unsigned)ok);
    if(d.error) return -1;
    return send_message(s,0x33,&b);
}
static int received(struct session *s,unsigned cmd,struct incoming *m) {
    switch(cmd) {
    case 0x25:
        if(!*m->mid) return -1;
        {
        int was_bound=s->bound;
        s->bound=m->bound==1;state(s,s->bound?"bound-query":"waiting-for-app-binding");
        if(!s->connect_sent || (!was_bound && s->bound)) {
            s->logged_in=0;return connect_message(s);
        }
        return 0;
        }
    case 3:
        if(!*m->mid || (*m->other && strcmp(m->other,s->cfg->sn))) { errno=EPROTO;return -1; }
        state(s,"connected-awaiting-bound-user");return 0;
    case 0x10: {
        if(!s->connect_sent || !*m->mid) { errno=EPROTO;return -1; }
        uint8_t data[512];struct pb_out b;pb_init(&b,data,sizeof data);
        pb_string(&b,1,m->mid);pb_string(&b,2,s->cfg->type);pb_string(&b,3,s->cfg->sn);
        if(send_message(s,0x11,&b)) return -1;
        s->logged_in=1;s->bound=m->bound!=0;
        state(s,s->bound?"bound-online":"waiting-for-app-binding");
        if(s->bound) return device_list(s);
        return 0;
    }
    case 0x32: return wol_request(s,m);
    case 0x26: s->bound=0;s->logged_in=0;state(s,"server-disconnected");return -1;
    default: return 0;
    }
}
static int run_session(struct config *c,int bind_only) {
    struct session s={.cfg=c,.sequence=((uint64_t)time(NULL)<<24)^monotonic_ms()};
    state(&s,"connecting");
    s.t=transport_open(c->host,c->port,c->ca,c->plain);
    if(!s.t) return -1;
    int result=-1;
    if(check_bound(&s)) goto done;
    s.heartbeat_at=monotonic_ms()+c->heartbeat*1000;s.devices_at=monotonic_ms()+60000;
    uint64_t connected_at=monotonic_ms(),last_rx=connected_at;
    while(!stopping) {
        if(lan_take_activation(c->lan)) {
            fprintf(stderr,"LAN activation: refreshing UU cloud connection\n");
            result=3;goto done;
        }
        uint8_t header[8];
        int r=transport_read(s.t,header,sizeof header,1000);
        if(r<0) goto done;
        if(r>0) {
            if(transport_exact(s.t,header+r,sizeof header-(size_t)r)) goto done;
            uint32_t size,cmd;memcpy(&size,header,4);memcpy(&cmd,header+4,4);
            size=ntohl(size);cmd=ntohl(cmd);
            if(size<4 || size>MAX_FRAME) { errno=EPROTO;goto done; }
            if(c->verbose) fprintf(stderr,"RX command=%u bytes=%u\n",cmd,size-4);
            struct pb_in in={transport_exact,s.t,size-4,0};struct incoming m;
            if(cmd==1 || cmd==3 || cmd==0x10 || cmd==0x25 || cmd==0x26 || cmd==0x32) {
                if(parse_message(&in,cmd,&m)||received(&s,cmd,&m)) goto done;
            } else if(pb_skip(&in,in.left)) goto done;
            last_rx=monotonic_ms();
            if(bind_only && s.logged_in && s.bound) {
                result=0;goto done;
            }
        }
        uint64_t now=monotonic_ms();
        if(now-last_rx>180000 || (!s.logged_in && now-connected_at>60000)) {
            errno=ETIMEDOUT;goto done;
        }
        if(now>=s.heartbeat_at) {
            if(echo(&s)) goto done;
            s.heartbeat_at=now+c->heartbeat*1000;
            if(!s.bound && check_bound(&s)) goto done;
        }
        if(s.logged_in && s.bound && now>=s.devices_at) {
            if(device_list(&s)) goto done;s.devices_at=now+60000;
        }
    }
    result=0;
done:
    transport_close(s.t);state(&s,result==0&&bind_only?"bound":"stopped");
    return result;
}
static int selftest(void) {
    uint8_t bytes[32],a[6],magic[102];struct pb_out out;
    pb_init(&out,bytes,sizeof bytes);pb_string(&out,1,"a");pb_uint(&out,5,1);
    const uint8_t expected[]={10,1,'a',40,1};
    if(out.error||out.len!=sizeof expected||memcmp(bytes,expected,sizeof expected)) return 1;
    struct pb_memory m={bytes,out.len};struct pb_in in={pb_memory_read,&m,out.len,0};
    struct pb_field f;uint8_t ch;
    if(pb_next(&in,&f)!=1||f.number!=1||f.len!=1||pb_take(&in,&ch,1)||ch!='a'||
       pb_next(&in,&f)!=1||f.number!=5||f.value!=1||pb_next(&in,&f)!=0) return 1;
    if(mac_parse("02:11:22:33:44:55",a)) return 1;
    wol_packet(a,magic);
    for(unsigned i=0;i<6;i++) if(magic[i]!=255) return 1;
    for(unsigned i=0;i<16;i++) if(memcmp(magic+6+i*6,a,6)) return 1;
    if(mac_parse("02:11:22:33:44:55junk",a)==0 || mac_parse("ff:ff:ff:ff:ff:ff",a)==0) return 1;
    puts("selftest: protobuf and 102-byte WOL packet OK");return 0;
}
static void usage(void) {
    puts("uu-wol 0.2.0 (UU wire protocol v14.14.4)\n"
         "Usage: uu-wol [options] run|bind|probe|sn|status|wake MAC|selftest\n"
         "  -c FILE             configuration file\n"
         "  -i IFACE            LAN bridge (default br-lan)\n"
         "  --sn SN             original router SN; defaults to bridge MAC\n"
         "  --type TYPE         original router type (default openwrt)\n"
         "  --model MODEL       router model\n"
         "  --host HOST --port N  UU endpoint (default rglg.uu.163.com:16000)\n"
         "  --ca ROOT.der       alternate trusted root certificate\n"
         "  --http-port N --https-port N  LAN discovery (default 16363 / 14554)\n"
         "  --listen-ip IPV4    LAN listener override; defaults to bridge IPv4\n"
         "  --device MAC,IP,NAME  known device, retained when offline (IP may be -)\n"
         "  --broadcast IPV4 --wol-port N  WOL UDP target (default 255.255.255.255:9)\n"
         "  --once              one connection attempt; do not reconnect\n"
         "  --verbose           show message numbers and sizes\n"
         "  --plain             explicit unencrypted transport for local protocol tests\n"
         "Binding: keep bind running, then associate the printed SN in the UU App.");
}
int main(int argc,char **argv) {
    struct config c={.iface="br-lan",.type="openwrt",.model="OpenWrt",
        .host="rglg.uu.163.com",.port="16000",.broadcast="255.255.255.255",
        .state="/tmp/uu-wol.state",.wol_port=9,.heartbeat=30,.retry=15,
        .http_port=16363,.https_port=14554};
    const char *cmd="run",*wake_mac=NULL;
    if(gethostname(c.hostname,sizeof c.hostname-1)) copy(c.hostname,sizeof c.hostname,"OpenWrt");
    for(int i=1;i<argc;i++) {
        const char *a=argv[i];
        if(!strcmp(a,"--help")||!strcmp(a,"-h")) { usage();return 0; }
        if(!strcmp(a,"--verbose")) { c.verbose=1;continue; }
        if(!strcmp(a,"--once")) { c.once=1;continue; }
        if(!strcmp(a,"--plain")) { c.plain=1;continue; }
        if(!strcmp(a,"-c")) {
            if(++i>=argc||load_config(&c,argv[i])) { perror("configuration");return 1; }continue;
        }
        if(a[0]=='-') {
            const char *key=NULL;
            if(!strcmp(a,"-i")) key="interface";
            else if(!strcmp(a,"--wol-port")) key="wol_port";
            else if(!strcmp(a,"--http-port")) key="http_port";
            else if(!strcmp(a,"--https-port")) key="https_port";
            else if(!strcmp(a,"--listen-ip")) key="listen_ip";
            else if(a[1]=='-') key=a+2;
            if(!key||++i>=argc||option(&c,key,argv[i])) { fprintf(stderr,"Invalid option: %s\n",a);return 1; }
            continue;
        }
        cmd=a;
        if(!strcmp(cmd,"wake")) {
            if(++i>=argc) { usage();return 1; }wake_mac=argv[i];
        } else if(strcmp(cmd,"run")&&strcmp(cmd,"bind")&&strcmp(cmd,"probe")&&strcmp(cmd,"sn")&&
                  strcmp(cmd,"status")&&strcmp(cmd,"selftest")) { usage();return 1; }
    }
    if(!strcmp(cmd,"selftest")) return selftest();
    if(!strcmp(cmd,"status")) {
        FILE *f=fopen(c.state,"r");char line[256];
        if(!f) { perror(c.state);return 1; }
        while(fgets(line,sizeof line,f)) fputs(line,stdout);
        fclose(f);return 0;
    }
    if(!strcmp(cmd,"wake")) {
        int r=wol_send(c.iface,wake_mac,c.broadcast,c.wol_port);
        if(r) { perror("WOL");return 1; }puts("WOL packet sent");return 0;
    }
    signal(SIGPIPE,SIG_IGN);signal(SIGINT,on_signal);signal(SIGTERM,on_signal);
    if(!strcmp(cmd,"probe")) {
        struct transport *t=transport_open(c.host,c.port,c.ca,c.plain);
        if(!t) return 1;transport_close(t);puts("Connection and certificate verification OK");return 0;
    }
    if(!*c.sn && legacy_sn(&c)) {
        uint8_t mac[6];
        if(interface_mac(c.iface,mac)) { perror(c.iface);return 1; }
        mac_format(mac,c.sn);
    }
    for(const char *p=c.sn;*p;p++) if(!isalnum((unsigned char)*p)&&!strchr(":._-#",*p)) {
        fprintf(stderr,"Invalid SN\n");return 1;
    }
    printf("sn=%s\n",c.sn);fflush(stdout);
    if(!strcmp(cmd,"sn")) return 0;
    c.lan=lan_start(c.iface,c.listen_ip,c.http_port,c.https_port,c.type,c.sn,c.model,c.verbose);
    if(!c.lan && (c.http_port||c.https_port)) {
        perror("LAN discovery could not start");
        return 1;
    }
    if(c.plain) fprintf(stderr,"Explicit plain transport enabled for %s:%s\n",c.host,c.port);
    do {
        int r=run_session(&c,!strcmp(cmd,"bind"));
        if(r==3 && !stopping) continue;
        if(r==0||c.once) { lan_stop(c.lan);return r<0?1:r; }
        fprintf(stderr,"Connection ended; retry in %u seconds\n",c.retry);
        for(unsigned i=0;i<c.retry&&!stopping;i++) {
            if(lan_take_activation(c.lan)) break;
            struct timespec wait={.tv_sec=1};nanosleep(&wait,NULL);
        }
    } while(!stopping);
    lan_stop(c.lan);
    return 0;
}
