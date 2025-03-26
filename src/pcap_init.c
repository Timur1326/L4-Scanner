
#include <stdlib.h>
#include <pcap.h>
#include <stdbool.h>

/**
 * @brief Function for initializing capture handle with given interface and filter
 * 
 * @param interface 
 * @param filter_select
 * @return pcap_t* 
 */
pcap_t *init_capture(const char *interface, bool filter_select) {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Open live capture handle with given interface and 1000 ms timeout
    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, 1000, errbuf);
    if (!handle) {
        fprintf(stderr, "pcap_open_live error: %s\n", errbuf);
        exit(1);
    }

    struct bpf_program fp;
    const char *filter_exp;

    // Set filter expression based on protocol    
    if (filter_select) {
        filter_exp = "icmp";
    } else {
        filter_exp = "tcp and dst port 54321";
    }

    // Compile filter expression and load it into handle
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "Error compile: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        exit(1);
    }

    // Set filter to handle 
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Error load filter: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        exit(1);
    }

    // Free filter
    pcap_freecode(&fp);
    return handle;
}
