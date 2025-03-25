#define LIBNET_ENABLE_IPV6  // Включаем поддержку IPv6 в libnet
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libnet.h>
#include <arpa/inet.h>
#include <netinet/in.h>


int get_interface_ipv6(const char *interface, struct libnet_in6_addr *src_ip6) {
    //если интерфейс "en6", вернуть 2001:db8::1
    if (inet_pton(AF_INET6, "2001:db8::1", src_ip6) != 1) {
        return -1;
    }
    return 0;
}


void send_syn(const char *target_ip, int port, const char *interface) {
    libnet_t *l = NULL;
    char errbuf[LIBNET_ERRBUF_SIZE];
    int is_ipv6 = 0;
    struct in_addr addr4;
    struct in6_addr addr6;

    // Определяем, является ли target_ip IPv4 или IPv6
    if (inet_pton(AF_INET, target_ip, &addr4) == 1) {
        is_ipv6 = 0;
    } else if (inet_pton(AF_INET6, target_ip, &addr6) == 1) {
        is_ipv6 = 1;
    } else {
        fprintf(stderr, "Error: wrong IP address %s\n", target_ip);
        return;
    }

    if (!is_ipv6) {
        // IPv4-ветка
        l = libnet_init(LIBNET_RAW4, interface, errbuf);
        if (l == NULL) {
            fprintf(stderr, "Error initializing libnet (IPv4): %s\n", errbuf);
            return;
        }

        uint32_t src_ip = libnet_get_ipaddr4(l);
        uint32_t dst_ip = libnet_name2addr4(l, target_ip, LIBNET_DONT_RESOLVE);
        if (dst_ip == (uint32_t)-1) {
            fprintf(stderr, "Error: wrong IPv4 address %s\n", target_ip);
            libnet_destroy(l);
            exit(1);
        }

        // Строим TCP SYN-пакет для IPv4
        libnet_build_tcp(
            54321, port,       // исходный и целевой порты
            0, 0,              // SEQ и ACK
            TH_SYN,            // флаг SYN
            32767,             // размер окна
            0, 0,              // контрольная сумма (вычисляется автоматически)
            LIBNET_TCP_H,      // длина TCP-заголовка
            NULL, 0,           // payload отсутствует
            l, 0
        );

        // Строим IPv4-заголовок
        libnet_build_ipv4(
            LIBNET_IPV4_H + LIBNET_TCP_H,  // общая длина пакета
            0, 242, 0, 64, IPPROTO_TCP,      // TOS, ID, TTL, протокол
            0, src_ip, dst_ip, 
            NULL, 0, l, 0
        );
    } 
    else {
        // IPv6-ветка
        l = libnet_init(LIBNET_RAW6, interface, errbuf);
        if (l == NULL) {
            fprintf(stderr, "Error initializing libnet (IPv6): %s\n", errbuf);
            return;
        }

        // Получаем целевой IPv6-адрес.
        struct libnet_in6_addr dst_ip6 = libnet_name2addr6(l, target_ip, LIBNET_DONT_RESOLVE);
        // Получаем исходный IPv6-адрес для интерфейса (реализуйте get_interface_ipv6, например, через getifaddrs)
        struct libnet_in6_addr src_ip6;
        if (get_interface_ipv6(interface, &src_ip6) != 0) {
            fprintf(stderr, "Error getting IPv6 address for interface %s\n", interface);
            libnet_destroy(l);
            return;
        }

        // Строим TCP SYN-пакет для IPv6
        libnet_ptag_t tcp_tag = libnet_build_tcpv6(
            54321, port,       // исходный и целевой порты
            0, 0,              // SEQ и ACK
            TH_SYN,            // флаг SYN
            32767,             // размер окна
            0,                 // контрольная сумма (автоматически, если 0)
            0,                 // urgent pointer
            LIBNET_TCP_H,      // длина TCP заголовка
            NULL, 0,           // payload отсутствует
            l, 0
        );
        if (tcp_tag == -1) {
            fprintf(stderr, "Error building TCPv6 header: %s\n", libnet_geterror(l));
            libnet_destroy(l);
            return;
        }

        // Строим IPv6-заголовок
        libnet_ptag_t ip_tag = libnet_build_ipv6(
            LIBNET_IPV6_H + LIBNET_TCP_H,  // общая длина пакета
            0,              // traffic class
            0,              // flow label
            IPPROTO_TCP,    // следующий заголовок (TCP)
            64,             // hop limit
            src_ip6,        // исходный IPv6-адрес (struct libnet_in6_addr)
            dst_ip6,        // целевой IPv6-адрес (struct libnet_in6_addr)
            NULL, 0, l, 0
        );
        if (ip_tag == -1) {
            fprintf(stderr, "Error building IPv6 header: %s\n", libnet_geterror(l));
            libnet_destroy(l);
            return;
        }
    }

    if (libnet_write(l) == -1) {
        fprintf(stderr, "Error sending packet: %s\n", libnet_geterror(l));
        exit(1);
    } else {
        // printf("SYN packet sent to %s:%d via %s\n", target_ip, port, interface);
    }

    libnet_destroy(l);
}