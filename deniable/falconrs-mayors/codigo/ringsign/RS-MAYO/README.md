# MAYO-C Ring Signature Implementation

This is an implementation of a 2-party ring signature scheme based on the MAYO post-quantum signature algorithm. This code is part of a research paper on Signal's deniability and post-quantum ring signatures. It is made available without any guarantees and shouldn't be used for production code.

The implementation builds upon MAYO, a multivariate quadratic signature scheme that was submitted to NIST's Post-Quantum Cryptography project. The official MAYO website is:

   https://pqmayo.org

This implementation extends MAYO's capabilities to support ring signatures, which allow a signer to create a signature that proves they are a member of a group (the "ring") without revealing which specific member they are. This provides strong privacy guarantees while maintaining the post-quantum security properties of the underlying MAYO signature scheme. The code currently supports rings of two users.

This implementation extends MAYO's reference implementation, and is provided only as a reference / for initial benchmarks. In particular it does not aim to provide fully optimized and secure code. See `test/bench.c` for code examples on how to generate ring signatures.

The code supports the parameter sets of MAYO submitted to the first round of NIST's call for additional signature schemes.

## Requirements

- CMake (version 3.5 or later)
- C99-compatible compiler
- Valgrind (for dynamic testing)
- Clang static analyzer (version 10 or later, for static analysis)

## Commands used for benchmarks in the paper

In the main directory, execute:

- `mkdir -p build`
- `cd build`
- `cmake -DMAYO_BUILD_TYPE=ref -DENABLE_AESNI=OFF ..`
- `make`

Then, in the `build` directory, run:

- `test/mayo_bench MAYO_1 500`
- `test/mayo_bench MAYO_2 500`
- `test/mayo_bench MAYO_3 500`
- `test/mayo_bench MAYO_5 500`

## Additional build options

For completeness, we describe the other build options available (notably for optimized builds). There are inherited from the MAYO-C reference implementation, but are not used in our paper.

In the main directory, execute:

- `mkdir -p build`
- `cd build`
- `cmake <Build Options> ..`
- `make`

The following build options have been used to report performance numbers in the specification:

1. Reference: `cmake -DMAYO_BUILD_TYPE=ref -DENABLE_AESNI=OFF ..`
2. Optimized (AES-NI enabled): `cmake -DMAYO_BUILD_TYPE=opt -DENABLE_AESNI=ON ..`
3. Optimized (AES-NI disabled): `cmake -DMAYO_BUILD_TYPE=opt -DENABLE_AESNI=OFF ..`
4. AVX2: `cmake -DMAYO_BUILD_TYPE=avx2 -DENABLE_AESNI=ON ..`


We describe all the available build options below.

CMake build options can be specified with `-D<BUILD_OPTION>=<VALUE>`.

### ENABLE_TESTS

Builds a test harness for the library, the default value is `ON`.

### ENABLE_CT_TESTING

Builds the library with instrumentation for constant-time behavior testing, the default value is `OFF`. Valgrind development files are used for this build option.

### ENABLE_PARAMS_DYNAMIC

Builds the library as a single library dynamically supporting all mayo parameter sets. If the option is turned off, multiple libraries for each parameter sets are built, which usually comes with a performance gain. The default value is `OFF`.

### ENABLE_STRICT

Builds the library in strict mode: warnings terminate compilation). The default value is `ON`.

### MAYO_BUILD_TYPE

Specifies the build type for which Mayo is built. The options are `ref`, `opt` and `avx2`. The effect is the following:

- `ref` builds MAYO implemented with portable C code for native target architecture, using run-time parameters.
- `opt` builds MAYO implemented with optimized portable C code, compiled with `-march=native` (if available) and AES acceleration (if available)
- `avx2` builds MAYO implemented with optimized AVX2 code, compiled with `-march=native` (if available) and AES acceleration (if available)

The default build type if none is specified is `opt`.

### CMAKE_BUILD_TYPE

Can be used to specify special build types. The options are:

- `ASAN`: Builds with AddressSanitizer memory error detector.
- `MSAN`: Builds with MemorySanitizer detector for uninitialized reads.
- `LSAN`: Builds with LeakSanitizer for run-time memory leak detection.
- `UBSAN`: Builds with UndefinedBehaviorSanitizer for undefined behavior detection.

The default build type uses `-O3 -Wstrict-prototypes -Wno-error=strict-prototypes -fvisibility=hidden -Wno-error=implicit-function-declaration -Wno-error=attributes`.

## Build artifacts

The following artifacts are built:

- `libmayo_common_sys.a`: library with common crypto - AES, Keccak and system random number generator.
- `libmary_common_test.a`: library with common crypto for deterministic tests - AES, Keccak and CTR-DRBG PRNG.
- `libmayo_<level>.a`: library for `MAYO_<level>`.
- `libmayo_<level>_test`: library for `MAYO_<level>`, only for test, using the deterministic CTR-DRBG as backend.
- `libmayo_<level>_nistapi.a`: library for `MAYO_<level>` against the NIST API.
- `libmayo_<level>_nistapi_test.a`: library for `MAYO_<level>` against the NIST API. Only for test, using the deterministic CTR-DRBG as backend.
- `mayo_bench_<param>`: Benchmarking suites.
- `mayo_test_kat_<param>` (`opt` and `avx2`), `mayo_test_kat` (`ref`): KAT test suites.
- `mayo_test_scheme_<param>` (`opt` and `avx2`), `mayo_test_scheme` (`ref`): Self-test suites.
- `PQCgenKAT_sign_<param>`: App for generating NIST KAT.
- `example_<param>` (`opt` and `avx2`), `example_mayo` (`ref`): Example app using the MAYO API.
- `example_nistapi_<param>`: Example app using the NIST API.

## Benchmarks

A benchmarking suite is built and runs with the following command, where `params` specifies the MAYO parameter set and `runs` the number of benchmark runs:

If `MAYO_BUILD_TYPE` is `opt` or `avx2`:
- `test/mayo_bench_<param> <runs>`,

If `MAYO_BUILD_TYPE` is `ref`:
- `test/mayo_bench <param> <runs>`,

The benchmarks profile the `MAYO.CompactKeyGen`, `MAYO.expandSK`, `MAYO.expandSK`, `MAYO.sign` and `MAYO.verify` functions, as well as the ring signature generation functions. The results are reported in CPU cycles if available on the host platform, and timing in nanoseconds otherwise.

## Project Structure

- `include`: MAYO public header files
- `KAT`: Known Answer Test files
- `src`: MAYO source code
- `src/mayo_<x>` MAYO implementation with NIST signature API
- `src/common`: MAYO common components (RNG, AES, SHAKE)
- `src/generic`: MAYO generic C source code
- `src/<arch>`: MAYO <arch> specific source code
- `test`: MAYO test code

## License

This project extends the code of [MAYO-C](https://github.com/PQCMayo/MAYO-C) which is licensed under Apache-2.0. Our code modifications are made available under the same license. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Third party code is used in some test and common code files:

- `common/aes_c.c`; MIT: "Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>"
- `common/aes128ctr.c`: MIT: "Copyright (c) 2016-2021 Open Quantum Safe project" and Public Domain
- `common/fips202.c`: Public Domain
- `common/randombytes_system.c`: MIT: Copyright (c) 2017 Daan Sprenkels <hello@dsprenkels.com>

See also the SPDX License Identifiers in the respective files.
