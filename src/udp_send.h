#ifndef udp_send_H
#define udp_send_H

#include <stdio.h>
#include <stdlib.h>
#include <libnet.h>


void send_udp(char *target_ip, int target_port, const char *iface);


#endif