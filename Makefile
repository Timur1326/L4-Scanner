# CC = gcc

# # CFLAGS = -std=c17 -lnet -lpcap -Wall -Wextra -O2
# # CFLAGS = -std=c17 -Wall -Wextra -O2 -lnet -lpcap
# # CFLAGS = -std=c17 -Wall -Wextra -O2 -lpcap
# CFLAGS = -std=c17 -Wall -Wextra -O2 -D_BSD_SOURCE -lpcap




# #  -Wpedantic -Werror

# SRC = src/main.c src/tcp_send.c src/tcp_response.c src/udp_send.c src/udp_response.c

# TARGET = ipk-l4-scan

# all: $(TARGET)

# $(TARGET): $(SRC)
# 	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

# clean:
# 	rm -f $(TARGET)

# # Пересборка
# rebuild: clean all



CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -O2 -D_DEFAULT_SOURCE 
LDLIBS = -lpcap -lnet

SRC = src/main.c src/tcp_send.c src/tcp_response.c src/udp_send.c src/udp_response.c
TARGET = ipk-l4-scan

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC) $(LDLIBS)

clean:
	rm -f $(TARGET)

rebuild: clean all
