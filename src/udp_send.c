#include <stdio.h>
#include <stdlib.h>
#include <libnet.h>

void send_udp(const char *target_ip, int target_port, const char *iface) {
    libnet_t *l;
    char errbuf[LIBNET_ERRBUF_SIZE];

    l = libnet_init(LIBNET_RAW4, iface, errbuf);
    if (l == NULL) {
        fprintf(stderr, "Ошибка инициализации libnet: %s\n", errbuf);
        return;
    }

    uint32_t src_ip = libnet_get_ipaddr4(l);
    uint32_t dst_ip = libnet_name2addr4(l, target_ip, LIBNET_DONT_RESOLVE);
    if (dst_ip == (uint32_t)-1) {
        fprintf(stderr, "Ошибка: неверный IP-адрес %s\n", target_ip);
        libnet_destroy(l);
        return;
    }

    uint16_t src_port = 54321;
    uint16_t payload_len = 0; 

    libnet_build_udp(
        src_port,                // исходный порт
        target_port,             // целевой порт
        LIBNET_UDP_H + payload_len, // общая длина UDP-заголовка + полезной нагрузки
        0,                       // контрольная сумма (вычисляется автоматически)
        NULL,                    // полезная нагрузка (отсутствует)
        payload_len,
        l,
        0
    );

    // Построение IPv4-заголовка
    libnet_build_ipv4(
        LIBNET_IPV4_H + LIBNET_UDP_H + payload_len, // общая длина пакета
        0,                // TOS
        libnet_get_prand(LIBNET_PRu16), // ID
        0,                // флаги/смещение фрагмента
        64,               // TTL
        IPPROTO_UDP,      // протокол (UDP)
        0,                // контрольная сумма (автоматически)
        src_ip,
        dst_ip,
        NULL, 0,
        l,
        0
    );

    if (libnet_write(l) == -1) {
        fprintf(stderr, "Ошибка отправки пакета: %s\n", libnet_geterror(l));
    } else {
        // printf("UDP-пакет отправлен на %s:%d через libnet\n", target_ip, target_port);
    }

    libnet_destroy(l);
}