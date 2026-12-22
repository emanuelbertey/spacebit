/******************************************************************************
 *
 * This code is written by Zhenfei Zhang @ OnboardSecurity
 *
 ******************************************************************************/
/*
 * test.c
 *
 *  Created on: May 14, 2018
 *      Author: zhenfei
 */


#include "raptor.h"
#include <time.h>


#if defined(__i386__) || defined(__x86_64__)
#define print_unit printf("kcycles\n");
#else
#define print_unit printf("μs\n");
#endif

static inline int64_t cpucycles(void) {
#if defined(__i386__) || defined(__x86_64__)
    unsigned int hi, lo;

    asm volatile ("rdtsc" : "=a" (lo), "=d"(hi));
    return ((int64_t) lo) | (((int64_t) hi) << 32);
#else
    struct timespec time;
    clock_gettime(CLOCK_REALTIME, &time);
    return (int64_t)(time.tv_sec * 1e9 + time.tv_nsec);
#endif
}

//  standard library process time

static inline double cpu_clock_secs()
{
    return ((double)clock()) / ((double)CLOCKS_PER_SEC);
}

int test_raptor()
{


    int             i, j;
    int64_t         start, end;
    float           time_keygen, time_sign, time_verify;
    raptor_data     data[NOU];
    unsigned char   *sk;
    unsigned char   *seedH;
    int64_t         *H;

    int             mlen = 16;
    unsigned char   m[]  = "Raptor: next generation of Falcon with stealth mode";


    /* initializing public param */
    seedH           =   malloc(SEEDLEN);
    H               =   malloc(sizeof(int64_t)*DIM);
    randombytes(seedH,SEEDLEN);
    pol_unidrnd_with_seed(H, DIM, PARAM_Q, seedH, SEEDLEN);

    /* initializing pk */
    for (i=0;i<NOU;i++)
    {
        data[i].c   =   malloc(sizeof(int64_t)*DIM);
        data[i].d   =   malloc(sizeof(int64_t)*DIM);
        data[i].r0  =   malloc(sizeof(int64_t)*DIM);
        data[i].r1  =   malloc(sizeof(int64_t)*DIM);
        data[i].h   =   malloc(sizeof(int64_t)*DIM);
    }

    /* initializing sk */
    sk              =   malloc(CRYPTO_SECRETKEYBYTES);


    time_keygen =   0;
    time_sign   =   0;
    time_verify =   0;

    for  (i=0;i<NOU-1;i++)
    {
        raptor_fake_keygen(data[i]);
    }

    //  timing
    size_t iter = 100;
    double ts, to;
    uint64_t cc;


    iter = 16;
    do
    {
        iter *= 2;
        ts = cpu_clock_secs();
        cc = cpucycles();

        for (i = 0; i < iter; i++)
        {
            raptor_keygen(data[NOU-1], sk);
        }
        cc = cpucycles() - cc;
        ts = cpu_clock_secs() - ts;
    } while (ts < to);
    time_keygen = cc / iter / 1000.0;


    iter = 16;
    do
    {
        iter *= 2;
        ts = cpu_clock_secs();
        cc = cpucycles();

        for (i = 0; i < iter; i++)
        {
            raptor_sign(m, mlen, data, sk, H);
        }
        cc = cpucycles() - cc;
        ts = cpu_clock_secs() - ts;
    } while (ts < to);
    time_sign = cc / iter / 1000.0;

    iter = 16;
    do
    {
        iter *= 2;
        ts = cpu_clock_secs();
        cc = cpucycles();

        for (i = 0; i < iter; i++)
        {
            raptor_verify(m, mlen, data, H);
        }
        cc = cpucycles() - cc;
        ts = cpu_clock_secs() - ts;
    } while (ts < to);
    time_verify = cc / iter / 1000.0;


    /* printing public data */
    // for(i=0;i<NOU;i++)
    //     print_raptor_data(data[i]);

    printf("bench keygen :%f\n", time_keygen);
    printf("bench sign :%f\n", time_sign);
    printf("bench verify :%f\n", time_verify);



    free(H);
    free(seedH);
    free(sk);
    for (i=0;i<NOU;i++)
    {
        free(data[i].c);
        free(data[i].d);
        free(data[i].r0);
        free(data[i].r1);
        free(data[i].h);
    }

    printf("Raptor: next generation of Falcon with stealth mode\n");

    return 0;
}



int test_ring_mul()
{
    int64_t  *a,*b,*res;
    uint16_t  r;
    int i;
    int n=512;
    a    = malloc (sizeof(int64_t)*n);
    b    = malloc (sizeof(int64_t)*n);
    res  = malloc (sizeof(int64_t)*n*2);


    for(i=0;i<n;i++)
    {
        rng_uint16(&r);
        a[i] = r%PARAM_Q;
        rng_uint16(&r);
        b[i] = r%PARAM_Q;
    }

    ring_mul (res,a,b,n);



    printf("a:\n");
    for (i=0;i<n;i++)
        printf("%lld, ",(long long)a[i]);
    printf("\n");


    printf("b:\n");
    for (i=0;i<n;i++)
        printf("%lld, ",(long long)b[i]);
    printf("\n");

    printf("res:\n");
    for (i=0;i<n;i++)
        printf("%lld, ",(long long)(res[i]%PARAM_Q));
    printf("\n");

    return 0;
}


int main()
{
    printf("All values are in "); print_unit;
    test_raptor();
    // test_linkable_raptor();
}
