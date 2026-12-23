CC ?= clang
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter
OPENSSL_PREFIX ?= /opt/homebrew/opt/openssl@3
CFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib -lcrypto -lpthread

SRC = src/main.c src/crypto.c src/mfi_identity.c src/tlv8.c src/bplist.c src/rtsp.c src/mdns.c
BIN = build/carplay-poc

all: $(BIN)

$(BIN): $(SRC) src/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDFLAGS)

selftest: $(BIN)
	./$(BIN) --selftest --no-mdns

run: $(BIN)
	./$(BIN) --rtsp-port 7000

clean:
	rm -rf build

.PHONY: all selftest run clean
