#ifndef TCP_RESPONSE_H
#define TCP_RESPONSE_H

#include <pcap.h>

void tcp_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms);

#endif 