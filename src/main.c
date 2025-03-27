#include <stdlib.h>
#include <stdbool.h>
#include <getopt.h>
#include <string.h>
#include <ifaddrs.h>
#include <signal.h>

#include "main.h"
#include "udp_send.h"
#include "udp_response.h"
#include "tcp_send.h"
#include "tcp_response.h"
#include "pcap_init.h"

volatile sig_atomic_t stop = 0;


void handle_sight(int sig) {
    (void)sig;
    stop = 1;
}

// Struсture for storing arguments and options
struct option long_options[] = {
    {"interface", optional_argument, NULL, 'i'},
    {"wait", required_argument, NULL, 'w'},
    {"pu", required_argument, NULL, 'U'},  
    {"pt", required_argument, NULL, 'T'},  
    {NULL, 0, NULL, 0}
} ;

/**
 * @brief Function for printing help
 * 
 * @param void
 */
void print_help() {
    printf("Usage: ./ipk-l4-scan [-i interface | --interface interface] [--pu port-ranges | --pt port-ranges | -u port-ranges | -t port-ranges] {-w timeout} [domain-name | ip-address]\n");
}

/**
 * @brief Function for listing and print all interfaces 
 * 
 *  @param void
 */
void list_interfaces() {
    struct ifaddrs *ifaddr, *ifa;
    int count = 1;

    // Get list of interfaces
    if (getifaddrs(&ifaddr) == -1) {
        exit(1);
    }

    // Loop through interfaces
    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        // Skip interfaces without address
        if (ifa->ifa_addr == NULL) continue;  

        // Get family of address
        int family = ifa->ifa_addr->sa_family;

        if (family == AF_INET) { 
            struct sockaddr_in *addr = (struct sockaddr_in *) ifa->ifa_addr;
            printf("%d. %s - %s\n", count++, ifa->ifa_name, inet_ntoa(addr->sin_addr));
        }
    }

    freeifaddrs(ifaddr);
    exit(0);  
}

/**
 * @brief Function for getting interface IP address
 * 
 * @param interface 
 * @return char* 
 */
char* get_interface_ip(const char *interface) {
    struct ifaddrs *ifaddr, *ifa;
    static char ip[INET_ADDRSTRLEN]; 

    // Get list of interfaces
    if (getifaddrs(&ifaddr) == -1) {
        exit(1);
    }

    // Loop through interfaces
    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        // Skip interfaces without address
        if (ifa->ifa_addr == NULL) continue;
        
        // Get family of address and check if it is the desired interface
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

/**
 * @brief Function for parsing port list and storing it in port_list_t structure
 * 
 * @param ports_str 
 * @param plist 
 * @param default_proto 
 */
void parse_port_list(const char *ports_str, port_list_t *plist, protocol_t default_proto) {

    // If no ports are specified
    if (ports_str == NULL) {
        plist->ports = NULL;
        plist->count = 0;
        return;
    }

    
    int count = 1;
    // Count number of ports
    for (size_t i = 0; i < strlen(ports_str); i++) {
        if (ports_str[i] == ',')
            count++;
    }
    // Allocate memory for ports
    plist->ports = malloc(sizeof(port_info_t) * count);
    if (plist->ports == NULL) {
        fprintf(stderr, "Error: malloc\n");
        exit(1);
    }

    plist->count = count;

    // Copy string to avoid strtok modifying it
    char *copy = strdup(ports_str);
    if (copy == NULL) {
        fprintf(stderr, "Error: strdup\n");
        exit(1);
    }
    char *token = strtok(copy, ",");
    int index = 0;
    
    // Loop through ports and store them in port_list_t structure
    while (token != NULL && index < count) {
        plist->ports[index].number = atoi(token);
        plist->ports[index].proto = default_proto;
        token = strtok(NULL, ",");
        index++;
    }
    free(copy);
}

/**
 * @brief Function for parsing arguments and load them into arg_t structure
 * 
 * @param argc 
 * @param argv 
 * @param arguments 
 */
void parse_arg(int argc, char *argv[], arg_t *arguments) {

    // If no arguments are passed, print help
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
    
    // Loop through arguments
    while ((opt = getopt_long(argc, argv, "i::w:u:t:", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'i':
                if (optarg == NULL && optind < argc && argv[optind][0] != '-') {
                    optarg = argv[optind]; 
                    optind++; 
                }
                if (optarg == NULL) {
                    // List interfaces if no interface is specified
                    list_interfaces();
                } else {
                    // Get IP address of interface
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
    // Check if target IP is specified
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

/**
 * @brief Function for resolving host to IPV4 address
 * 
 * @param host 
 * @return char* 
 */
char *resolve_host(const char *host) {
    static char ipstr[INET6_ADDRSTRLEN];

    struct in_addr addr4;

    // Check if host is already in IPV4 format
    if (inet_pton(AF_INET, host, &addr4) == 1) {
        inet_ntop(AF_INET, &addr4, ipstr, sizeof(ipstr));
        return ipstr;
    }

    struct addrinfo hints, *res, *p;
    int status;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;    
    hints.ai_socktype = SOCK_STREAM; 

    // Get address info    
    if ((status = getaddrinfo(host, NULL, &hints, &res)) != 0) {
        fprintf(stderr, "Error getaddrinfo\n");
        exit(1);
    }
    
    // Loop through results and get IPV4 address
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

    // Structure for storing arguments and options
    arg_t arguments;

    signal(SIGINT, handle_sight);

    // Default timeout value
    arguments.timeout = 5000;
    // Parse arguments
    parse_arg(argc, argv, &arguments);
    
    // Handles for TCP and UDP
    pcap_t *tcp_handle = NULL;
    pcap_t *udp_handle = NULL;

    // Initialize handle for TCP 
    if (arguments.tcp_ports.count > 0) {
        tcp_handle = init_capture(arguments.interface, false); 
        if (!tcp_handle) {
            fprintf(stderr, "Error init tcp handler\n");
            exit(1);
        }
    }

    // Initialize handle for UDP
    if (arguments.udp_ports.count > 0) {
        udp_handle = init_capture(arguments.interface, true); 
        if (!udp_handle) {
            fprintf(stderr, "Error init tcp handler\n");
            exit(1);
        }

    }

    // Resolve target IP
    arguments.target_ip = resolve_host(arguments.target_ip);

    if (arguments.tcp_ports.count > 0) {
        for (int i = 0; i < arguments.tcp_ports.count; i++) {
            if (stop) break;
            // Send SYN packet 
            send_syn(arguments.target_ip, arguments.tcp_ports.ports[i].number, arguments.interface);
            // Wait for response
            tcp_response(tcp_handle, arguments.target_ip, arguments.tcp_ports.ports[i].number, arguments.timeout);
        }
        // Close handle
        pcap_close(tcp_handle);
    }
    if (arguments.udp_ports.count > 0) {
        for (int i = 0; i < arguments.udp_ports.count; i++) {
            if (stop) break;
            // Send UDP packet
            send_udp(arguments.target_ip, arguments.udp_ports.ports[i].number, arguments.interface);
            // Wait for response
            udp_response(udp_handle, arguments.target_ip, arguments.udp_ports.ports[i].number, arguments.timeout);
        }
        // Close handle
        pcap_close(udp_handle);
    }

    // Free allocated memory
    free(arguments.tcp_ports.ports);
    free(arguments.udp_ports.ports);

    return 0;
}

