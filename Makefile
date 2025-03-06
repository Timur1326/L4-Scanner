CC = gcc

CFLAGS = -std=c17 -Wall -Wextra
#  -Wpedantic -Werror

SRC = src/main.c

TARGET = ipk-l4-scan

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)

# Пересборка
rebuild: clean all