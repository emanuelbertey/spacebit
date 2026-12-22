Falcon-based ring signature implementation
==========================================

This is an implementation of a 2-party ring signature scheme based on the Falcon post-quantum signature algorithm. This code is part of a research paper on Signal's deniability and post-quantum ring signatures. It is made available without any guarantees and shouldn't be used for production code.

The implementation builds upon Falcon, which is a post-quantum signature algorithm standardized by NIST:

   https://falcon-sign.info/

This implementation extends Falcon's capabilities to support ring signatures, which allow a signer to create a signature that proves they are a member of a group (the "ring") without revealing which specific member they are. This provides strong privacy guarantees while maintaining the post-quantum security properties of the underlying Falcon signature scheme. The code currently supports rings of two users. See `speed.c` for code examples on how to generate ring signatures.

This implementation extends Falcon's reference implementation, and is provided only as a reference / for initial benchmarks. In particular, it does not aim to provide fully optimized and secure code.

Commands used for benchmarks in the paper
-----------------------------------------

In the main directory, execute:

- `make`
- `./speed`

General usage
-------------

Our implementation inherits the compilation options of the original Falcon implementation for more general usage. See the Makefile for compilation flags, and config.h for configurable options. Type 'make' to compile: this will generate two binaries called 'test_falcon' and 'speed'. 'test_falcon' runs unit tests to verify that everything computes the expected values. 'speed' runs performance benchmarks on Falcon-256, Falcon-512 and Falcon-1024 (Falcon-256 is a reduced version that is faster and smaller than Falcon-512, but provides only reduced security, and not part of the "official" Falcon), as well as their 2-party ring signature counterparts.

Applications that want to use Falcon normally work on the external API,
which is documented in the "falcon.h" and "falconrs.h" files. This is the only files that
an external application needs to use.

LICENSE
-------

This code is provided under the MIT license.

The original Falcon code was written by Thomas Pornin <thomas.pornin@nccgroup.com>. The ring signature extension was developed as part of our research work on post-quantum ring signatures by Guilhem Niot <guilhem@gniot.fr>.
