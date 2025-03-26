#ifndef PCAP_INIT_H
#define PCAP_INIT_H

#include <pcap.h>


pcap_t *init_capture(const char *interface, bool filter_select);

#endif