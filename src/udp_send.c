#include <stdio.h>
#include <stdlib.h>
#include <libnet.h>

void send_udp(const char *target_ip, int target_port, const char *iface) {
    libnet_t *l;
    char errbuf[LIBNET_ERRBUF_SIZE];

    l = libnet_init(LIBNET_RAW4, iface, errbuf);
    if (l == NULL) {
        fprintf(stderr, "Error init libnet: %s\n", errbuf);
        return;
    }
    uint32_t src_ip = libnet_get_ipaddr4(l);
    uint32_t dst_ip = libnet_name2addr4(l, target_ip, LIBNET_DONT_RESOLVE);
    if (dst_ip == (uint32_t)-1) {
        fprintf(stderr, "Error wrong ip %s\n", target_ip);
        libnet_destroy(l);
        return;
    }

    uint16_t src_port = 54321;
    uint16_t payload_len = 0; 

    libnet_build_udp(
        src_port,                
        target_port,             
        LIBNET_UDP_H + payload_len, 
        0,                       
        NULL,                    
        payload_len,
        l,
        0
    );

    libnet_build_ipv4(
        LIBNET_IPV4_H + LIBNET_UDP_H + payload_len,
        0,                
        libnet_get_prand(LIBNET_PRu16), 
        0,                
        64,              
        IPPROTO_UDP,      
        0,                
        src_ip,
        dst_ip,
        NULL, 0,
        l,
        0
    );

    if (libnet_write(l) == -1) {
        fprintf(stderr, "Error sending packet: %s\n", libnet_geterror(l));
    } 

    libnet_destroy(l);
}