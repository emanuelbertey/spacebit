# 2-party Post-Quantum Ring Signatures

This repository contains implementations of 2-party ring signature schemes based on post-quantum signature algorithms. These implementations are part of our research paper on Signal's deniability and post-quantum ring signatures optimized for the 2-party setting: "Concrete Treatment of Signal Handshake’s Deniability: Efficient Post-Quantum Deniable Ring Signature" (USENIX Security '25), by Shuichi Katsumata, Guilhem Niot, Ida Tucker, and Thom Wiggers. The code is made available without any guarantees and shouldn't be used for production code.

## Implementations

This repository contains two different instantiations of 2-party ring signatures:

1. **Falcon-based Ring Signatures** (`RS-falcon/`): An implementation based on the [Falcon](https://falcon-sign.info/) lattice-based signature scheme, which has been standardized by NIST.

2. **MAYO-based Ring Signatures** (`RS-MAYO/`): An implementation based on the [MAYO](https://pqmayo.org) multivariate quadratic signature scheme, which was submitted to NIST's call for additional signature schemes.

Both implementations extend their respective base signature schemes to support ring signatures.

Prior work's reference code is included in the `prevworks` folder. The `README.md` file in that folder gives further information.

## Research Context

These implementations were developed as part of a research work on Signal's deniability properties. The code is provided as a reference implementation and for initial benchmarks. In particular, it does not aim to provide fully optimized and secure code.

## Building and Testing

Each implementation has its own build system and testing framework. Please refer to the respective README files in each directory for detailed instructions:

- [Falcon-based Ring Signatures README](RS-falcon/README.md)
- [MAYO-based Ring Signatures README](RS-MAYO/README.md)

To reproduce the benchmarks of the paper in Table 3, refer to the instructions of the section `Commands used for benchmarks in the paper` in each README. Note that benchmarks require an x86 machine to output cycle counts.

A compiler suite (e.g., `Make`, `gcc`) is required for building, e.g. install `build-essential` on Ubuntu distributions.
**Additional dependencies required to build prior works' code are documented in the respective folders.**

We also include the code of previous works in `prevworks`, and refer to `prevworks/README.md` for instructions on how to build and run the benchmarks of Table 6 in the paper.

## Dockerfile

We have checked if all schemes build in a clean Ubuntu environment by using the included `Dockerfile`.
It puts the generated binaries in the `/out` subdirectory.
This can be used as follows to obtain the binaries:

```sh
podman build -t rs-c-code .
podman create --name=rs-c-code-tmp rs-c-code
podman cp rs-c-code-tmp:/out ./out
podman rm rs-c-code-tmp
```

Alternatively, one can also run a shell in the container after building, or just refer to the `Dockerfile` for build instructions.

## License

Both implementations extend their respective reference implementations and are made available under the same licenses:

- The Falcon-based implementation extends code under the MIT license
- The MAYO-based implementation extends code under the Apache-2.0 license

See the respective README files for detailed license information and attributions.

## Authors

The ring signature extensions were developed by Guilhem Niot <guilhem@gniot.fr>.
