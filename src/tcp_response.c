#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <string.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <time.h>
#include <arpa/inet.h>
#include <stdio.h>            // printf, fprintf, stderr...
#include <stdlib.h>           // malloc, free, exit...
#include <string.h>           // strdup, strcmp, memset...
#include <unistd.h>           // close, etc.
#include <time.h>             // clock_gettime, CLOCK_MONOTONIC
#include <sys/types.h>        // u_char, u_short, u_int, etc. (BSD-typedef'ы)
#include <sys/socket.h>       // socket, AF_INET, AF_INET6
#include <netinet/in.h>       // struct sockaddr_in, htons, in_port_t
#include <netinet/ip.h>       // struct ip
#include <netinet/tcp.h>      // struct tcphdr
#include <arpa/inet.h>        // inet_ntoa, inet_pton, htonl, ntohs, etc.
#include <netdb.h>            // getaddrinfo, freeaddrinfo, struct addrinfo
#include <pcap/pcap.h>        // сам pcap.h
#include <libnet.h>           // если используете libnet


#define ETHERNET_HEADER_LEN 14 

pcap_t *init_capture(const char *interface, int timeout_ms) {

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, timeout_ms, errbuf);
    if (handle == NULL) {
        fprintf(stderr, " Cannot open the device %s: %s\n", interface, errbuf);
        return NULL;
    }
    
    struct bpf_program fp;
    const char *filter_exp = "icmp or (tcp and dst port 54321)";
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, " Filter compilation error \"%s\": %s\n", filter_exp, pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, " Unable to install the filter \"%s\": %s\n", filter_exp, pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return NULL;
    }
    pcap_freecode(&fp);
    return handle;
}

void process_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms) {
    struct pcap_pkthdr *header;
    const u_char *packet;
    int res;
    int found = 0;

    struct timespec start, current;
    clock_gettime(CLOCK_MONOTONIC, &start);

    while (1) {
        res = pcap_next_ex(handle, &header, &packet);
        if (res == 1) { 
            int linktype = pcap_datalink(handle);
            int offset = (linktype == DLT_EN10MB) ? ETHERNET_HEADER_LEN : 4;
            struct ip *ip_hdr = (struct ip*)(packet + offset);
            int ip_hdr_len = ip_hdr->ip_hl * 4;
            struct tcphdr *tcp_hdr = (struct tcphdr*)(packet + offset + ip_hdr_len);

            if (strcmp(target_ip, inet_ntoa(ip_hdr->ip_src)) == 0 &&
                ntohs(tcp_hdr->th_sport) == target_port) {
                if ((tcp_hdr->th_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK)) {
                    printf("%s %d tcp open\n", target_ip, target_port); // recived SYN+ACK
                } else if (tcp_hdr->th_flags & TH_RST) {
                    printf("%s %d tcp closed\n", target_ip,target_port); // recived RST
                } else {
                    printf("%s %d tcp: Unexpected response (flags: 0x%x)\n", target_ip,target_port, tcp_hdr->th_flags);
                }
                found = 1;
                break;
            }
        }
       
        clock_gettime(CLOCK_MONOTONIC, &current);
        int elapsed_ms = (current.tv_sec - start.tv_sec) * 1000 + (current.tv_nsec - start.tv_nsec) / 1000000;
        if (elapsed_ms > timeout_ms) {
            break;
        }
    }
    if (!found) {
        // printf("Port %d/tcp: filtered\n", target_port); // no response
        printf("%s %d tcp filtered\n", target_ip, target_port); 

    }
}