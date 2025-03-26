#include <stdlib.h>
#include <stdbool.h>
#include <getopt.h>
#include <string.h>
#include <ifaddrs.h>

#include "udp_send.h"
#include "udp_response.h"
#include "tcp_send.h"
#include "tcp_response.h"
#include "pcap_init.h"



typedef enum {
    PROTOCOL_TCP,
    PROTOCOL_UDP,
    PROTOCOL_UNKNOWN
} protocol_t;

typedef struct {
    int number;         
    protocol_t proto;   
} port_info_t;


typedef struct {
    port_info_t *ports; 
    int count;          
} port_list_t;

typedef struct {
    char *interface;
    char *interface_ip;
    int timeout;
    port_list_t tcp_ports; 
    port_list_t udp_ports; 
    char *target_ip;
} arg_t;



