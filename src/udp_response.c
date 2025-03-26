#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <stdio.h>
#include <pcap.h>



// Ethernet header length
#define ETHERNET_HEADER_LEN 14

/**
 * @brief Function for waiting for UDP response and printing the result of the udp scan
 * 
 * @param handle 
 * @param target_ip 
 * @param target_port 
 * @param timeout_ms 
 */
void udp_response (pcap_t *handle, const char *target_ip, int target_port, int timeout_ms) {
    struct pcap_pkthdr *header;
    const u_char *packet;

    int found = 0;
    
    // Get file descriptor from handle
    int fd = pcap_get_selectable_fd(handle);
    if (fd == -1) {
        fprintf(stderr, "pcap_get_selectable_fd failed\n");
        return;
    }

    // Set timeout for select
    struct timeval timeout;
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;

    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(fd, &readfds);

    // Wait for response or timeout
    int ret = select(fd + 1, &readfds, NULL, NULL, &timeout);
    if (ret < 0) {
        fprintf(stderr,"Error select");
        return;
    } else if (ret == 0) {
        printf("%s %d udp open\n", target_ip, target_port); //(timeout)
        return;
    }

    // Get next packet from handle 
    int res = pcap_next_ex(handle, &header, &packet);
    if (res == 1) {
        // Get IP and ICMP header 
        int linktype = pcap_datalink(handle);
        int offset = (linktype == DLT_EN10MB) ? ETHERNET_HEADER_LEN : 0;
        struct ip *ip_hdr = (struct ip *)(packet + offset);
        int ip_hdr_len = ip_hdr->ip_hl * 4;

        // Check if packet is from target IP and port
        if (ip_hdr->ip_p == IPPROTO_ICMP) {
            struct icmp *icmp_hdr = (struct icmp *)(packet + offset + ip_hdr_len);
            
            // Check if packet is ICMP port unreachable
            if (icmp_hdr->icmp_type == 3 && icmp_hdr->icmp_code == 3) {
                // Get original IP and UDP header
                struct ip *orig_ip = (struct ip *)((u_char *)icmp_hdr + 8);
                int orig_ip_hdr_len = orig_ip->ip_hl * 4;

                struct udphdr *orig_udp = (struct udphdr *)((u_char *)orig_ip + orig_ip_hdr_len);

                if (ntohs(orig_udp->uh_dport) == target_port) {
                    printf("%s %d udp closed\n", target_ip, target_port); //(ICMP port unreachable)
                    found = 1;
                }
            }
        }
    }
    // If packet is not received 
    else if (res == -1) {
        fprintf(stderr, "Error pcap_next_ex\n");
    }
    // If no packet is received
    if (!found) {
        printf("%s %d udp open\n", target_ip, target_port);//(no ICMP response)
    }
}
