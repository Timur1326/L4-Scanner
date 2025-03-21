CC = gcc

CFLAGS = -std=c17 -I/opt/homebrew/opt/libnet/include -L/opt/homebrew/opt/libnet/lib -lnet -lpcap -Wall -Wextra -O2
#  -Wpedantic -Werror

SRC = src/main.c src/tcp_send.c src/tcp_response.c src/udp_send.c src/udp_response.c

TARGET = ipk-l4-scan

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)

# Пересборка
rebuild: clean all