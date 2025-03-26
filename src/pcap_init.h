#ifndef PCAP_INIT_H
#define PCAP_INIT_H

#include <stdlib.h>
#include <pcap.h>
#include <stdbool.h>

pcap_t *init_capture(const char *interface, bool use_nonblock);

#endif