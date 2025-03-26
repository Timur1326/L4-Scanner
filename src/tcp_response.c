#include <time.h>
#include <string.h>   
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>       


// Ethernet header length
#define ETHERNET_HEADER_LEN 14 

/**
 * @brief Function for waiting for TCP response and printing the result of the tcp scan
 * 
 * @param handle 
 * @param target_ip 
 * @param target_port 
 * @param timeout_ms 
 */
void tcp_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms) {
    struct pcap_pkthdr *header;
    const u_char *packet;
    int res;
    int found = 0;

    // Get current time
    struct timespec start, current;
    clock_gettime(CLOCK_MONOTONIC, &start);

    while (1) {
        // Get next packet from handle
        res = pcap_next_ex(handle, &header, &packet);

        // If packet is received
        if (res == 1) { 
            // Get IP and TCP header
            int linktype = pcap_datalink(handle);
            int offset = (linktype == DLT_EN10MB) ? ETHERNET_HEADER_LEN : 4;
            struct ip *ip_hdr = (struct ip*)(packet + offset);
            int ip_hdr_len = ip_hdr->ip_hl * 4;
            struct tcphdr *tcp_hdr = (struct tcphdr*)(packet + offset + ip_hdr_len);

            // Check if packet is from target IP and port
            if (strcmp(target_ip, inet_ntoa(ip_hdr->ip_src)) == 0 &&
                ntohs(tcp_hdr->th_sport) == target_port) {
                // Check if packet is SYN-ACK
                if ((tcp_hdr->th_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK)) {
                    printf("%s %d tcp open\n", target_ip, target_port); 
                } 
                // Check if packet is RST
                else if (tcp_hdr->th_flags & TH_RST) {
                    printf("%s %d tcp closed\n", target_ip,target_port); 
                } 
                found = 1;
                break;
            }
        }
       
        // Get current time and check if timeout is reached
        clock_gettime(CLOCK_MONOTONIC, &current);
        int elapsed_ms = (current.tv_sec - start.tv_sec) * 1000 + (current.tv_nsec - start.tv_nsec) / 1000000;
        if (elapsed_ms > timeout_ms) {
            break;
        }
    }
    // If no packet is received
    if (!found) {
        printf("%s %d tcp filtered\n", target_ip, target_port); 
    }
}