CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wstrict-prototypes -Werror
CPPFLAGS += -Iinclude
LDLIBS += -lcrypto
SRC = src/main.c src/core/io.c src/crypto/crypto.c src/encryption/encryption.c src/signing/signing.c src/signing/certificate.c src/verification/verification.c src/api/api.c src/security/security.c
OBJ = $(SRC:.c=.o)
.PHONY: all clean test
all: build/aegis build/aegis-sign build/aegis-verify build/aegis-encrypt build/aegis-inspect
build/aegis: $(OBJ)
	mkdir -p build
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)
build/aegis-sign build/aegis-verify build/aegis-encrypt build/aegis-inspect: build/aegis
	ln -sf aegis $@
test: all
	$(CC) $(CFLAGS) $(CPPFLAGS) -o build/test_aegis tests/test_aegis.c $(filter-out src/main.c,$(SRC)) $(LDLIBS)
	./build/test_aegis
	./build/aegis self-test
clean:
	rm -f $(OBJ) build/aegis build/aegis-sign build/aegis-verify build/aegis-encrypt build/aegis-inspect build/test_aegis
