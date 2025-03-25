#include <sys/types.h> 
#include <ifaddrs.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "tcp_send.h"
#include "tcp_response.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netdb.h>
#include "udp_send.h"
#include "udp_response.h"
#include "main.h"
#include <stdbool.h>


void print_help() {
    printf("Usage: ./ipk-l4-scan [-i interface | --interface interface] [--pu port-ranges | --pt port-ranges | -u port-ranges | -t port-ranges] {-w timeout} [domain-name | ip-address]\n");
}

void list_interfaces() {
    struct ifaddrs *ifaddr, *ifa;
    int count = 1;

    if (getifaddrs(&ifaddr) == -1) {
        exit(1);
    }

    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;  

        int family = ifa->ifa_addr->sa_family;

        if (family == AF_INET) { 
            struct sockaddr_in *addr = (struct sockaddr_in *) ifa->ifa_addr;
            printf("%d. %s - %s\n", count++, ifa->ifa_name, inet_ntoa(addr->sin_addr));
        }
    }

    freeifaddrs(ifaddr);
    exit(0);  
}

char* get_interface_ip(const char *interface) {
    struct ifaddrs *ifaddr, *ifa;
    static char ip[INET_ADDRSTRLEN]; 

    if (getifaddrs(&ifaddr) == -1) {
        exit(EXIT_FAILURE);
    }

    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;

        if (ifa->ifa_addr->sa_family == AF_INET && strcmp(ifa->ifa_name, interface) == 0) {
            struct sockaddr_in *addr = (struct sockaddr_in *) ifa->ifa_addr;
            strcpy(ip, inet_ntoa(addr->sin_addr));
            freeifaddrs(ifaddr);
            return ip; 
        }
    }

    freeifaddrs(ifaddr);
    return NULL; 
}

void parse_port_list(const char *ports_str, port_list_t *plist, protocol_t default_proto) {
    if (ports_str == NULL) {
        plist->ports = NULL;
        plist->count = 0;
        return;
    }

    int count = 1;
    for (size_t i = 0; i < strlen(ports_str); i++) {
        if (ports_str[i] == ',')
            count++;
    }
    plist->ports = malloc(sizeof(port_info_t) * count);
    if (plist->ports == NULL) {
        perror("malloc");
        exit(EXIT_FAILURE);
    }
    plist->count = count;

    char *copy = strdup(ports_str);
    if (copy == NULL) {
        perror("strdup");
        exit(EXIT_FAILURE);
    }
    char *token = strtok(copy, ",");
    int index = 0;
    while (token != NULL && index < count) {
        plist->ports[index].number = atoi(token);
        plist->ports[index].proto = default_proto;
        token = strtok(NULL, ",");
        index++;
    }
    free(copy);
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

    char *tcp_ports_str = NULL;
    char *udp_ports_str = NULL;
    

    while ((opt = getopt_long(argc, argv, "i::w:u:t:", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'i':
                if (optarg == NULL && optind < argc && argv[optind][0] != '-') {
                    optarg = argv[optind]; 
                    optind++; 
                }
                if (optarg == NULL) {
                    list_interfaces();
                } else {
                    arguments->interface = optarg;
                    arguments->interface_ip = get_interface_ip(arguments->interface);
                    if (arguments->interface_ip) {
                        // printf(" Selected interface: %s (IP: %s)\n", arguments->interface, arguments->interface_ip);
                    } else {
                        fprintf(stderr, "Error:  IP for interface %s\n", arguments->interface);
                        exit(1);
                    }
                }
                break;
            case 'w':
                arguments->timeout = atoi(optarg);
                if (arguments->timeout <= 0) {
                    exit(1);
                }
                break;
            case 'u':
                if (pu_flag) {
                    fprintf(stderr, "Error: you can not use -u and --pu together\n");
                    exit(1);
                }
                udp_flag = 1;
                udp_ports_str = optarg;
                break;
            case 'U':  // --pu
                if (udp_flag) {
                    fprintf(stderr, "Error: you can not use -u and --pu together\n");
                    exit(1);
                }
                pu_flag = 1;
                udp_ports_str = optarg;
                break;
            case 't':
                if (pt_flag) {
                    fprintf(stderr, "Error: you can not use -t and --pt together\n");
                    exit(1);
                }
                tcp_flag = 1;
                tcp_ports_str = optarg;
                break;
            case 'T':  // --pt
                if (tcp_flag) {
                    fprintf(stderr, "Error: you can not use -t and --pt together\n");
                    exit(1);
                }
                pt_flag = 1;
                tcp_ports_str = optarg;
                break;
            case '?': 
                fprintf(stderr, "Error: unknown argument %s\n", argv[optind - 1]);
                exit(1);
        }
    }
    if (optind < argc) {
        arguments->target_ip = argv[optind];
        int identical = strcmp(arguments->target_ip,"localhost");
        if (identical == 0) {
            arguments->target_ip = "127.0.0.1";
        }
    } else {
        exit(1);
    }


    if (tcp_ports_str != NULL) {
        parse_port_list(tcp_ports_str, &arguments->tcp_ports, PROTOCOL_TCP);
    } else {
        arguments->tcp_ports.ports = NULL;
        arguments->tcp_ports.count = 0;
    }
    if (udp_ports_str != NULL) {
        parse_port_list(udp_ports_str, &arguments->udp_ports, PROTOCOL_UDP);
    } else {
        arguments->udp_ports.ports = NULL;
        arguments->udp_ports.count = 0;
    }
}

char *resolve_host(const char *host) {
    static char ipstr[INET6_ADDRSTRLEN];

    struct in_addr addr4;

    if (inet_pton(AF_INET, host, &addr4) == 1) {
        inet_ntop(AF_INET, &addr4, ipstr, sizeof(ipstr));
        return ipstr;
    }

    struct addrinfo hints, *res, *p;
    int status;
    
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;    
    hints.ai_socktype = SOCK_STREAM; 
    
    if ((status = getaddrinfo(host, NULL, &hints, &res)) != 0) {
        fprintf(stderr, "Error getaddrinfo: %s\n", gai_strerror(status));
        return NULL;
    }
    
    for(p = res; p != NULL; p = p->ai_next) {
        if (p->ai_family == AF_INET) { // IPv4
            struct sockaddr_in *ipv4 = (struct sockaddr_in *)p->ai_addr;
            inet_ntop(AF_INET, &(ipv4->sin_addr), ipstr, sizeof(ipstr));
            break;
        } 
    }
    
    freeaddrinfo(res);
    return ipstr;
}





int main(int argc, char *argv[]) {

    arg_t arguments;
    arguments.timeout = 5000;
    parse_arg(argc, argv, &arguments);
    

    pcap_t *tcp_handle = NULL;
    pcap_t *udp_handle = NULL;

    if (arguments.tcp_ports.count > 0) {
        tcp_handle = init_capture(arguments.interface, arguments.timeout, false); 
        if (!tcp_handle) {
            fprintf(stderr, "Error init tcp handler\n");
            exit(1);
        }
    }

    if (arguments.udp_ports.count > 0) {
        udp_handle = init_capture(arguments.interface, arguments.timeout, false); 
        if (!udp_handle) {
            fprintf(stderr, "Error init udp handler\n");
            exit(1);
        }
    }

    arguments.target_ip = resolve_host(arguments.target_ip);

    if (arguments.tcp_ports.count > 0) {
        for (int i = 0; i < arguments.tcp_ports.count; i++) {
            send_syn(arguments.target_ip, arguments.tcp_ports.ports[i].number, arguments.interface);
            process_response(tcp_handle, arguments.target_ip, arguments.tcp_ports.ports[i].number, arguments.timeout);
        }
        pcap_close(tcp_handle);
    }
    if (arguments.udp_ports.count > 0) {
        for (int i = 0; i < arguments.udp_ports.count; i++) {
            send_udp(arguments.target_ip, arguments.udp_ports.ports[i].number, arguments.interface);
            process_udp_response(udp_handle, arguments.target_ip, arguments.udp_ports.ports[i].number, arguments.timeout);

        }
        for (int i = 0; i < arguments.udp_ports.count; i++) {
        }
        pcap_close(udp_handle);
    }

    

    free(arguments.tcp_ports.ports);
    free(arguments.udp_ports.ports);

    return 0;
}

