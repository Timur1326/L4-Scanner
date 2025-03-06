#include <stdio.h>
#include "main.h"
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <getopt.h>

typedef struct {
    char *interface;
    int timeout;
    char *tcp_ports;
    char *udp_ports;
} arg_t ;

struct option long_options[] = {
    {"interface", required_argument, NULL, 'i'},
    {"wait", required_argument, NULL, 'w'},
    {"pu", required_argument, NULL, 'U'},  
    {"pt", required_argument, NULL, 'T'},  
    {NULL, 0, NULL, 0}
} ;

void print_help() {
    printf("Usage: ./ipk-l4-scan [-i interface | --interface interface] [--pu port-ranges | --pt port-ranges | -u port-ranges | -t port-ranges] {-w timeout} [domain-name | ip-address]\n");
}

void parse_arg(int argc, char *argv[], arg_t *arguments) {

    if (argc == 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        print_help();
        exit(0);
    }

    int opt;
    int option_index = 0;

    int tcp_flag = 0, pt_flag = 0; 
    int udp_flag = 0, pu_flag = 0;  

    while ((opt = getopt_long(argc, argv, "i:w:u:t:", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'i':
                arguments->interface = optarg;
                printf("Interface: %s\n", arguments->interface);
                break;
            case 'w':
                arguments->timeout = atoi(optarg);
                if (arguments->timeout <= 0) {
                    exit(1);
                }
                printf("Timeout: %d\n", arguments->timeout);
                break;
            case 'u':
                if (pu_flag) {
                    fprintf(stderr, "Error: you can not use -u and --pu together\n");
                    exit(1);
                }
                udp_flag = 1;
                arguments->udp_ports = optarg;
                printf("UDP ports: %s\n", arguments->udp_ports);
                break;
            case 'U':  // --pu
                if (udp_flag) {
                    fprintf(stderr, "Error: you can not use -u and --pu together\n");
                    exit(1);
                }
                pu_flag = 1;
                arguments->udp_ports = optarg;
                printf("UDP ports: %s\n", arguments->udp_ports);
                break;
            case 't':
                if (pt_flag) {
                    fprintf(stderr, "Error: you can not use -t and --pt together\n");
                    exit(1);
                }
                tcp_flag = 1;
                arguments->tcp_ports = optarg;
                printf("TCP ports: %s\n", arguments->tcp_ports);
                break;
            case 'T':  // --pt
                if (tcp_flag) {
                    fprintf(stderr, "Error: you can not use -t and --pt together\n");
                    exit(1);
                }
                pt_flag = 1;
                arguments->tcp_ports = optarg;
                printf("TCP ports: %s\n", arguments->tcp_ports);
                break;
            case '?': 
                fprintf(stderr, "Error: unknown argument %s\n", argv[optind - 1]);
                exit(1);
        }
    }

}

int main(int argc, char *argv[]) {

    arg_t arguments;

    parse_arg(argc, argv, &arguments);
    
    return 0;
}