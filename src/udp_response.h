#ifndef UDP_RESPONSE_H
#define UDP_RESPONSE_H

#include <pcap.h>

void udp_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms);

#endif 