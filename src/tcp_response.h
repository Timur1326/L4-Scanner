#ifndef TCP_RESPONSE_H
#define TCP_RESPONSE_H

#include <pcap.h>
#include <stdbool.h>


pcap_t *init_capture(const char *interface, int timeout_ms, bool use_nonblock);

void process_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms);

#endif 