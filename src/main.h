#ifndef MAIN_H
#define MAIN_H
#include <signal.h>


extern volatile sig_atomic_t stop;


// Protocol type
typedef enum {
    PROTOCOL_TCP, 
    PROTOCOL_UDP,
    PROTOCOL_UNKNOWN
} protocol_t;

// Structure for storing port information
typedef struct {
    int number;             // Port number
    protocol_t proto;       // Protocol
} port_info_t;

// Structure for storing ports
typedef struct { 
    port_info_t *ports;     // Array of port_info_t 
    int count;              // Number of ports
} port_list_t;

// Structure for storing arguments
typedef struct {
    char *interface;        // Interface name
    char *interface_ip;     // Interface IP address
    int timeout;            // Timeout value
    port_list_t tcp_ports;  // TCP ports
    port_list_t udp_ports;  // UDP ports
    char *target_ip;        // Target IP address
} arg_t;


#endif
