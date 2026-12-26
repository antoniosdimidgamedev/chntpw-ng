# Makefile for chntpw-ng (C implementation)
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
PREFIX  ?= /usr/local
DESTDIR ?=

SRC = src/crypto.c src/hive.c src/sam.c src/cli.c
HDR = include/chntpw_ng.h
OBJ = $(SRC:.c=.o)
BIN = chntpw-ng

.PHONY: all clean install uninstall

all: $(BIN)

$(BIN): $(OBJ) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(OBJ)

src/%.o: src/%.c $(HDR)
	$(CC) $(CFLAGS) -Iinclude -c -o $@ $<

clean:
	rm -f $(OBJ) $(BIN)

install: $(BIN)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/chntpw-ng
	install -d $(DESTDIR)$(PREFIX)/share/man/man1
	install -m 0644 debian/chntpw-ng.1 $(DESTDIR)$(PREFIX)/share/man/man1/chntpw-ng.1

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/chntpw-ng
	rm -f $(DESTDIR)$(PREFIX)/share/man/man1/chntpw-ng.1
