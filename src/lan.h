#ifndef UU_LAN_H
#define UU_LAN_H
struct lan_server;
struct lan_server *lan_start(const char *iface, const char *listen_ip, unsigned http_port,
                            unsigned https_port, const char *type, const char *sn,
                            const char *model, int verbose);
int lan_take_activation(struct lan_server *);
void lan_stop(struct lan_server *);
#endif
