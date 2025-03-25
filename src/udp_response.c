#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <time.h>
#include <string.h>
#include <stdio.h>

#define ETHERNET_HEADER_LEN 14

void process_udp_response(pcap_t *handle, const char *target_ip, int target_port, int timeout_ms) {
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
            int offset = (linktype == DLT_EN10MB) ? ETHERNET_HEADER_LEN : 0;

            struct ip *ip_hdr = (struct ip *)(packet + offset);
            int ip_hdr_len = ip_hdr->ip_hl * 4;

            if (ip_hdr->ip_p == IPPROTO_ICMP) {
                struct icmp *icmp_hdr = (struct icmp *)(packet + offset + ip_hdr_len);

                if (icmp_hdr->icmp_type == 3 && icmp_hdr->icmp_code == 3) {
                    struct ip *orig_ip = (struct ip *)((u_char *)icmp_hdr + 8);
                    int orig_ip_hdr_len = orig_ip->ip_hl * 4;

                    struct udphdr *orig_udp = (struct udphdr *)((u_char *)orig_ip + orig_ip_hdr_len);

                    if (ntohs(orig_udp->uh_dport) == target_port) {
                        printf("%s %d udp closed\n", target_ip, target_port);
                        found = 1;
                        break;
                    }
                }
            }
        } else if (res == -1) {
            fprintf(stderr, "pcap_next_ex error: %s\n", pcap_geterr(handle));
            break;
        } else if (res == -2) {
            break;
        }

        clock_gettime(CLOCK_MONOTONIC, &current);
        int elapsed_ms = (current.tv_sec - start.tv_sec) * 1000 +
                         (current.tv_nsec - start.tv_nsec) / 1000000;

        if (elapsed_ms >= timeout_ms) {
            printf("Time out\n");
            break;
        }
    }

    if (!found) {
        printf("%s %d udp open\n", target_ip, target_port);
    }
}
