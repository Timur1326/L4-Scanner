#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <getopt.h>
#include <stdio.h>
#include <stdbool.h>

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


struct option long_options[] = {
    {"interface", optional_argument, NULL, 'i'},
    {"wait", required_argument, NULL, 'w'},
    {"pu", required_argument, NULL, 'U'},  
    {"pt", required_argument, NULL, 'T'},  
    {NULL, 0, NULL, 0}
} ;

