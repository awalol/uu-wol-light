#ifndef UU_WOL_H
#define UU_WOL_H
#include <stddef.h>
#include <stdint.h>
int mac_parse(const char *, uint8_t[6]);
void mac_format(const uint8_t[6], char[18]);
void wol_packet(const uint8_t[6], uint8_t[102]);
int interface_mac(const char *, uint8_t[6]);
int wol_send(const char *, const char *, const char *, unsigned);
#endif
