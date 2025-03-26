#include "tcp_send.h"


/**
 * @brief Function for sending SYN packet to target IP and port 
 * 
 * @param target_ip 
 * @param port 
 * @param interface 
 */
void send_syn(char *target_ip, int port, const char *interface) {
    libnet_t *l = NULL;
    char errbuf[LIBNET_ERRBUF_SIZE];

    // Initialize libnet context
    l = libnet_init(LIBNET_RAW4, interface, errbuf);
    if (l == NULL) {
        fprintf(stderr, "Error initializing libnet: %s\n", errbuf);
        return;
    }

    // Get source and destination IP
    uint32_t src_ip = libnet_get_ipaddr4(l);
    // Resolve target IP
    uint32_t dst_ip = libnet_name2addr4(l, target_ip, LIBNET_DONT_RESOLVE);
    if (dst_ip == (uint32_t)-1) {
        fprintf(stderr, "Error: wrong ip %s\n", target_ip);
        libnet_destroy(l);
        exit(1);
    }
    
    // Build TCP packet 
    libnet_build_tcp(
        54321, port,       
        0, 0,              
        TH_SYN,            
        32767,             
        0, 0,              
        LIBNET_TCP_H,      
        NULL, 0,           
        l, 0
    );

    // Build IP packet 
    libnet_build_ipv4(
        LIBNET_IPV4_H + LIBNET_TCP_H,  
        0, 242, 0, 64, IPPROTO_TCP,      
        0, src_ip, dst_ip, 
        NULL, 0, l, 0
    );
    
    // Send packet 
    if (libnet_write(l) == -1) {
        fprintf(stderr, "Error sending packet: %s\n", libnet_geterror(l));
        exit(1);
    } 

    // Destroy libnet context
    libnet_destroy(l);
}