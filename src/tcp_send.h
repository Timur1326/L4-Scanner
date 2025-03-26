#ifndef tcp_send_H
#define tcp_send_H

#include <libnet.h>

void send_syn(char *target_ip, int port, const char *interface) ;

#endif