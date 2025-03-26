#ifndef TCP_RESPONSE_H
#define TCP_RESPONSE_H

#include <time.h>
#include <string.h>   
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

// Ethernet header length
#define ETHERNET_HEADER_LEN 14 

void tcp_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms);

#endif 