#ifndef UDP_RESPONSE_H
#define UDP_RESPONSE_H

#include <pcap.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <stdio.h>

// Ethernet header length
#define ETHERNET_HEADER_LEN 14

void udp_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms);
#endif 