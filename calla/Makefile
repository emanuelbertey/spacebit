CC ?= gcc
CFLAGS ?= -O3 -march=native -std=c11 -Wall -Wextra
LDLIBS = -lm -lz

LIB = common.c ext.c entries.c layout.c sumcheck.c ring.c abdlop.c \
      eval_constraints.c lnp22.c nucleus.c kem.c fo.c recipient.c
OBJ = $(LIB:.c=.o)

calla_c: $(OBJ) main.o
	$(CC) $(CFLAGS) -o $@ $(OBJ) main.o $(LDLIBS)

test_bits: $(OBJ) test_bits.o
	$(CC) $(CFLAGS) -o $@ $(OBJ) test_bits.o $(LDLIBS)

%.o: %.c calla.h
	$(CC) $(CFLAGS) -c $< -o $@

test: calla_c
	./calla_c

bits: test_bits
	./test_bits

clean:
	rm -f $(OBJ) main.o test_bits.o calla_c test_bits
