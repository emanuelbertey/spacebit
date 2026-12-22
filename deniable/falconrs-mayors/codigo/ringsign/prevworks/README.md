# Previous Works

This directory contains implementations of two previous works on ring signatures, and instructions on how to obtain the benchmarks of Table 6 in the paper.

## 1. Raptor

Raptor is a lattice-based (linkable) ring signature scheme that builds upon the Falcon signature scheme. It was published in the paper "Raptor: A Practical Lattice-Based (Linkable) Ring Signature" by Xingye Lu, Man Ho Au, and Zhenfei Zhang at ACNS 2019.

The implementation is taken from the authors' [GitHub repository](https://github.com/zhenfeizhang/raptor/tree/37d78152bbca69b27b13a184347ceaec8ffbd69f).

### Running Benchmarks

To run the Raptor benchmarks:
1. Navigate to the `raptor/Debug` directory
2. Run `make raptor` to compile the code
3. Run `./raptor` and report cycles count

Building these implementations additionally requires the OpenSSL headers.
On Ubuntu, make sure to install `libssl-dev`.

### Modifications

We modified the benchmarking code of Raptor to improve accuracy.

## 2. Calamari and Falafl

This implementation provides both linkable and unlinkable ring signatures based on isogenies and lattices. The scheme was published in the paper "Calamari and Falafl: Logarithmic (Linkable) Ring Signatures from Isogenies and Lattices" by Ward Beullens, Shuichi Katsumata, and Federico Pintore at ASIACRYPT 2020.

The implementation is taken from the authors' [GitHub repository](https://github.com/WardBeullens/Calamari-and-Falafl/tree/38a94bbfa39c211dbf10abc65b5aec7a0b9bc070).

### Running Benchmarks

Building these schemes additionally requires GMP development headers.
On Ubuntu, please install `libgmp-dev`

Additionally, the build files for this scheme require `xsltproc`.

To run the Calamari and Falafl benchmarks:
1. Navigate to the `Calamari-and-Falafl` directory
2. Use the following make commands to build Calamari (isogeny-based) and Falafl (lattice-based)
   ```bash
   make test_rs_iso    # Test ring signatures with isogenies
   make test_rs_lat    # Test ring signatures with lattices
   ```
3. Run
   ```
   ./test_rs_iso
   ./test_rs_lat
   ```
   and report cycles count.

**Note that `test_rs_iso` takes a while to run!**

### Modifications

We modified the code of Falafl to fix a compilation error, and to improve accuracy.

## Notes
- Benchmarks were run on a machine with a Ryzen Pro 7 5850U @ 3GHz.
