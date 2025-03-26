CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -O2 -D_DEFAULT_SOURCE -Wunused
LDLIBS = -lpcap -lnet

SRC = src/main.c src/tcp_send.c src/tcp_response.c src/udp_send.c src/udp_response.c src/pcap_init.c
TARGET = ipk-l4-scan

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC) $(LDLIBS)

clean:
	rm -f $(TARGET)

rebuild: clean all
