#include "pcap_init.h"

pcap_t *init_capture(const char *interface, bool use_nonblock) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, 1000, errbuf);
    if (!handle) {
        fprintf(stderr, "pcap_open_live error: %s\n", errbuf);
        exit(1);
    }

    struct bpf_program fp;
    const char *filter_exp;
    
    if (use_nonblock) {
        filter_exp = "icmp";
    } else {
        filter_exp = "tcp and dst port 54321";
    }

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
