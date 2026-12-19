/* randombytes() for mlkem-native: OS entropy via getrandom(2),
 * falling back to /dev/urandom. mlkem-native deliberately does
 * not ship an RNG; the consumer must provide a CSPRNG. */
#define _DEFAULT_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/random.h>
#include <errno.h>

int randombytes(uint8_t *out, size_t outlen) {
    size_t done = 0;
    while (done < outlen) {
        ssize_t n = getrandom(out + done, outlen - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        done += (size_t)n;
    }
    if (done == outlen) return 0;
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out + done, 1, outlen - done, f);
    fclose(f);
    return got == outlen - done ? 0 : -1;
}
