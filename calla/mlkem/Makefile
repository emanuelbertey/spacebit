# CALLA seal variant 3: official ML-KEM-768 via mlkem-native
# (git submodule, pinned; Apache-2.0 OR ISC OR MIT, see
# mlkem-native/LICENSE). Monolithic build: one compilation unit
# from the submodule, portable C backend, parameter set 768.
# First use: git submodule update --init (from repo root).
CC ?= gcc
CFLAGS ?= -O3 -march=native -std=c11 -Wall -Wextra
MLKFLAGS = -DMLK_CONFIG_PARAMETER_SET=768 \
           -DMLK_CONFIG_NAMESPACE_PREFIX=mlkem768 \
           -Imlkem-native/mlkem
LDLIBS = -lm -lz

CALLA_LIB = ../common.c ../ext.c ../entries.c ../layout.c \
            ../sumcheck.c ../ring.c ../abdlop.c \
            ../eval_constraints.c ../lnp22.c ../nucleus.c \
            ../kem.c ../fo.c ../recipient.c
OBJ = mlkem_native.o seal_mlkem.o randombytes_os.o test_mlkem.o \
      $(notdir $(CALLA_LIB:.c=.o))

test_mlkem: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDLIBS)

mlkem_native.o: mlkem-native/mlkem/mlkem_native.c
	$(CC) $(CFLAGS) $(MLKFLAGS) -std=c99 -c $< -o $@

seal_mlkem.o test_mlkem.o: %.o: %.c seal_mlkem.h ../calla.h
	$(CC) $(CFLAGS) $(MLKFLAGS) -c $< -o $@

randombytes_os.o: randombytes_os.c
	$(CC) $(CFLAGS) -c $< -o $@

%.o: ../%.c ../calla.h
	$(CC) $(CFLAGS) -c $< -o $@

test: test_mlkem
	./test_mlkem

clean:
	rm -f $(OBJ) test_mlkem
