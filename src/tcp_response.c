#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <string.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <time.h>
#include <arpa/inet.h>
#include <stdio.h>            
#include <stdlib.h>           
#include <string.h>           
#include <unistd.h>           
#include <time.h>             
#include <sys/types.h>        
#include <sys/socket.h>       
#include <netinet/in.h>      
#include <netinet/ip.h>       
#include <netinet/tcp.h>      
#include <arpa/inet.h>        
#include <netdb.h>            
#include <pcap/pcap.h>        
#include <libnet.h>           
#include <stdbool.h>  


#define ETHERNET_HEADER_LEN 14 


pcap_t *init_capture(const char *interface, int timeout_ms, bool use_nonblock) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, timeout_ms, errbuf);
    if (!handle) {
        fprintf(stderr, "pcap_open_live error: %s\n", errbuf);
        exit(1);
    }

    if (use_nonblock) {
        if (pcap_setnonblock(handle, 1, errbuf) == -1) {
            fprintf(stderr, "Error pcap_setnonblock: %s\n", errbuf);
            pcap_close(handle);
            exit(1);
        }
    }
    struct bpf_program fp;
    const char *filter_exp = "icmp or (tcp and dst port 54321)";
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "Error compile: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        exit(1);
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Error load filter: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        exit(1);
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
                    printf("%s %d tcp open\n", target_ip, target_port); 
                } else if (tcp_hdr->th_flags & TH_RST) {
                    printf("%s %d tcp closed\n", target_ip,target_port); 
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
        printf("%s %d tcp filtered\n", target_ip, target_port); 
    }
}