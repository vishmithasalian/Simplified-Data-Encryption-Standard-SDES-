CC = gcc
CFLAGS = -O2 -std=c11 -Wall -Wextra -Iinclude
SRCDIR = src
OBJ = $(SRCDIR)/sdes.o $(SRCDIR)/main.o $(SRCDIR)/utils.o
TARGET = sdes

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJ)

$(SRCDIR)/%.o: $(SRCDIR)/%.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(SRCDIR)/*.o $(TARGET)

test: all
	@echo "Running basic tests..."
	./sdes genkeys 1010000010
	./sdes avalanche 1010000010 1000
