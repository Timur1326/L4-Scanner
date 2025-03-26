#include "tcp_response.h"        


void tcp_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms) {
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