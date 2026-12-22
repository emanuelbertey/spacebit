---
title: "Post-Quantum Two-User Ring Signatures for Deniable Authentication"
abbrev: "PQ Two-User Ring Signatures"
category: info

docname: draft-hashimoto-cfrg-deniable-sigs-latest
submissiontype: IRTF  # also: "independent", "editorial", "IAB", or "IRTF"
number:
date:
consensus: true
v: 3
area: "IRTF"
workgroup: "Crypto Forum"
keyword:
 - deniable ring signatures
 - advanced primitives
 - post-quantum cryptography
venue:
  group: "Crypto Forum"
  type: "Research Group"
  mail: "cfrg@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/cfrg"
  github: "kaminomisosiru/draft-deniable-sigs"
  latest: "https://keitaro-hashimoto.jp/draft-deniable-sigs/draft-hashimoto-cfrg-deniable-sigs.html"

author:
 -
    fullname: "Keitaro Hashimoto"
    organization: AIST, Tokyo
    email: "keitaro.hashimoto@aist.go.jp"
 -
    fullname: "Shuichi Katsumata"
    organization: PQShield
    email: "shuichi.katsumata@pqshield.com"
 -
    fullname: "Thom Wiggers"
    organization: PQShield
    email: "thom@thomwiggers.nl"

normative:
   FALCON:
    target: https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Falcon-Round3.zip
    title: FALCON
    author:
      -
        ins: T. Prest
        name: Thomas Prest
      -
        ins: P.-A. Fouque
        name: Pierre-Alain Fouque
      -
        ins: J. Hoffstein
        name: Jeffrey Hoffstein
      -
        ins: P. Kirchner
        name: Paul Kirchner
      -
        ins: V. Lyubashevsky
        name: Vadim Lyubashevsky
      -
        ins: T. Pornin
        name: Thomas Pornin
      -
        ins: T. Ricosset
        name: Thomas Ricosset
      -
        ins: G. Seiler
        name: Gregor Seiler
      -
        ins: W. Whyte
        name: William Whyte
      -
        ins: Z. Zhang
        name: Zhenfei Zhang
    date: 2020
   MAYO:
    target: https://csrc.nist.gov/Projects/pqc-dig-sig/round-2-additional-signatures
    title: MAYO
    author:
      -
        ins: W. Beullens
        name: Ward Beullens
      -
        ins: F. Campos
        name: Fabio Campos
      -
        ins: S. Celi
        name: Sofía Celi
      -
        ins: B. Hess
        name: Basil Hess
      -
        ins: M. J. Kannwischer
        name: Matthias J. Kannwischer
    date: 2024
   KNTW25:
    target: https://eprint.iacr.org/2025/1090
    title: "Comprehensive Deniability Analysis of Signal Handshake Protocols: X3DH, PQXDH to Fully Post-Quantum with Deniable Ring Signatures"
    author:
      -
        ins: S. Katsumata
        name: Shuichi Katsumata
      -
        ins: G. Niot
        name: Guilhem Niot
      -
        ins: I. Tucker
        name: Ida Tucker
      -
        ins: T. Wiggers
        name: Thom Wiggers
    date: 2025-06-10
   FIPS202:
    target: https://doi.org/10.6028/NIST.FIPS.202
    title: "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions"
    author:
      -
        org: National Institute of Standards and Technology
    date: 2015-08
    seriesinfo:
      FIPS: "202"

informative:
   AOS02:
    target: https://doi.org/10.1007/3-540-36178-2_26
    title: "1-out-of-n Signatures from a Variety of Keys"
    author:
      -
        ins: M. Abe
        name: Masayuki Abe
      -
        ins: M. Ohkubo
        name: Miyako Ohkubo
      -
        ins: K. Suzuki
        name: Koutarou Suzuki
    date: 2002
   GJK24a:
    target: https://eprint.iacr.org/2024/890
    title: "Ring Signatures for Deniable AKEM: Gandalf's Fellowship"
    author:
      -
        ins: P. Gajland
        name: Phillip Gajland
      -
        ins: J. Janneck
        name: Jonas Janneck
      -
        ins: E. Kiltz
        name: Eike Kiltz
    date: 2024-06-04
   GJK24b:
    target: https://eprint.iacr.org/2024/1769
    title: "A Closer Look at Falcon"
    author:
      -
        ins: P. Gajland
        name: Phillip Gajland
      -
        ins: J. Janneck
        name: Jonas Janneck
      -
        ins: E. Kiltz
        name: Eike Kiltz
    date: 2024-10-30


--- abstract

This document specifies post-quantum two-user ring signature schemes for deniable authentication: FalconRS, built from Falcon, and MayoRS, built from MAYO. A sender signs a message for a ring that contains the public keys of the sender and of the recipient. The signature convinces the recipient that the sender signed the message. On the other hand, the signature does not convince a third party because the recipient could have produced the signature, thereby realizing deniable authentication.


--- middle

# Introduction

Digital signature schemes are fundamental cryptographic primitives for authenticating messages and protocol participants. For example, Transport Layer Security (TLS) {{?RFC8446}} uses digital signatures to authenticate servers and, when client authentication is employed, clients.  Messaging Layer Security (MLS) {{?RFC9420}} uses signatures to authenticate protocol messages, including messages that update the group state.

In a conventional digital signature scheme, a signer uses a secret signing key to sign a message, and a verifier checks the signature using the corresponding public verification key.
A valid signature provides cryptographic evidence that the message was signed by an entity possessing the signing key. Consequently, conventional digital signatures can provide third-party verifiability: a verifier can present the message and its signature to another party, who can independently verify the signature. This property is useful in many applications, but it is undesirable when the authentication mechanism is intended to preserve deniability.

Deniable authentication aims to authenticate a participant without producing a transcript that constitutes transferable cryptographic evidence of that participant's involvement. In particular, a recipient should be able to authenticate a message while remaining unable to convince an uninvolved third party, solely from the resulting transcript, that a particular sender generated it. This property is relevant to off-the-record communication and other privacy-sensitive applications in which disclosure of a communication transcript could expose the identities or activities of the participants.

Ring signatures provide one mechanism for realizing deniable authentication.
A ring signature is generated with respect to a set of public verification keys, called a ring. A signer holding a signing key corresponding to one of the verification keys in the ring can generate a signature without identifying which ring member acted as the signer. Informally, unforgeability requires that an adversary that does not possess eligible signing keys of the ring cannot generate a valid ring signature. signer privacy requires that signatures generated by different ring members are indistinguishable. The schemes in this document provide deniability, a relaxation of signer privacy defined in {{KNTW25}}: a signature does not provide hard evidence about which ring member generated it.

A two-user ring signature scheme can be used to obtain deniable authentication between a sender and a recipient. To authenticate a message, the sender generates a ring signature using a ring containing the public verification keys of both the sender and the recipient. Because the recipient knows that he/she did not generate the signature, successful verification provides assurance that the signature was generated using the sender's signing key, subject to the unforgeability guarantee of the scheme.
However, the resulting signature does not provide the same assurance to an uninvolved third party, because the recipient also possesses an eligible signing key and could have generated the signature. The transcript therefore does not, by itself, constitute transferable cryptographic evidence that the sender generated the message.

This document specifies post-quantum two-user ring signature schemes: FalconRS and MayoRS. FalconRS is constructed from Falcon {{FALCON}}, which forms the basis of FN-DSA, and MayoRS is constructed from MAYO {{MAYO}}. FalconRS follows the generic lattice-based ring signature construction of Gandalf {{GJK24a}}. MayoRS applies the transform of Abe, Ohkubo, and Suzuki {{AOS02}} to MAYO.
The document defines the syntax and security notions of two-user ring signature schemes and then specifies the algorithms and parameter sets of FalconRS and MayoRS.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

# Notation

This document uses the following notations.

- `a := b` denotes that some value `b` is assigned to `a`.
- `a == b` denotes `a` is equal to `b`.
- `a < b` denotes `a` is less than `b`.
- `a <= b` denotes `a` is less than or equal to `b`.
- `a || b` denotes octet-string concatenation.
- `a^b` denotes exponentiation of `a` to the power `b`.
- `a * b` denotes multiplication of `a` and `b`.
- `(a_0, ..., a_t)` denotes an ordered tuple. Tuple notation does not, by itself, specify an octet-string encoding.
- `floor(x)` denotes the largest integer less than or equal to the real number `x`.

- `ceil(x)` denotes the smallest integer greater than or equal to the real number `x`.

- For an integer `a` and a positive integer `b`, `a mod b` denotes the unique integer `r` in `[0, b - 1]` such that `a - r` is divisible by `b`. When applied to a polynomial or a vector, the reduction is applied to each coefficient or component.

- `|x|` denotes the absolute value of the real number `x`.

- `log2(x)` denotes the base-2 logarithm of the positive real number `x`.

- For a vector, array, or octet string `x`, `x[i]` denotes its element at index `i`.

- `{0, 1}` denotes the set of bits, and `{0, 1}^l` denotes the set of bit strings of length `l`.

- `FAIL` indicates an algorithm failure.

- `VALID` and `INVALID` are the verification results.

- `RandomOctets(L)` returns `L` independent, uniformly distributed octets.

Parameters and helper functions are scoped to the section defining the corresponding scheme. The same name may denote different procedures in Section 5 and Appendix A.

# Two-User Ring Signatures

This section defines the algorithms for a two-user ring signature scheme and explain the security notions.

## Key Generation

The `KeyGen` algorithm takes no input.
It outputs a verification key `rvk` and a signing key `rsk`.

~~~
KeyGen() -> (rvk, rsk)
~~~

## Signature Generation

The `Sign` algorithm takes a signing key `rsk`, an octet-string message `msg`, and a pair of verification keys `(rvk_0, rvk_1)`. The handling of their order is specified by the selected scheme.
It returns a signature `sig`, or `FAIL` if the verification key corresponding to rsk is not a member of the ring, if the ring is invalid, or under scheme-specific failure conditions specified by the selected scheme.

The verification key corresponding to `rsk` MUST be a member of the ring.

~~~
Sign(rsk, msg, (rvk_0, rvk_1)) -> sig or FAIL
~~~

## Signature Verification

The `Verify` algorithm takes a pair of verification keys `(rvk_0, rvk_1)`, a message `msg`, and a signature `sig`.
It outputs `VALID` if the signature is valid, and `INVALID` otherwise.

~~~
Verify((rvk_0, rvk_1), msg, sig) -> VALID or INVALID
~~~

## Security Notions

A two-user ring signature scheme is correct if the following holds for all key pairs `(rvk_0, rsk_0)` and `(rvk_1, rsk_1)` output by `KeyGen`, every message `msg`, and `b` in `{0, 1}`: every signature output by `Sign(rsk_b, msg, (rvk_0, rvk_1))` is accepted by `Verify((rvk_0, rvk_1), msg, sig)`.

The schemes in this document target unforgeability and deniability. {{KNTW25}} defines both notions formally.

Unforgeability:
: An adversary receives the verification keys of all users. It requests signatures from users on messages and rings of its choice, and it corrupts users to obtain their signing keys. It wins if it outputs a valid signature for a message `msg` and a ring `(rvk_0, rvk_1)` such that neither ring member is corrupted and it did not request a signature for `msg` and this ring. A scheme is unforgeable if no efficient adversary wins with non-negligible probability.

Deniability:
: An adversary receives the verification keys and the signing keys of all users. It requests signatures for messages `msg` and pairs of verification keys `(rvk_0, rvk_1)` of its choice. For a fixed bit `b`, every request is answered with a signature under the signing key of `rvk_b` for the ring of `rvk_0` and `rvk_1`. Let `p_b` be the probability that the adversary outputs `0`. A scheme is `(mu, delta)`-deniable if `p_0 <= mu * p_1 + delta` holds for every efficient adversary, where `delta` is negligible.

signer privacy is the case `mu = 1`. Deniability with `mu` close to 1 guarantees that a signature does not provide hard evidence about which signing key of the ring produced it.


# FalconRS: A Falcon-Based Two-User Ring Signature Scheme

This section specifies a two-user ring signature scheme based on Algorithm 11 of {{KNTW25}}. The scheme uses the key generation and sampling procedures specified in {{FALCON}}, Specification v1.2. Imported procedures and the public-key format are those of {{FALCON}}. FN-DSA has no published specification at the time of writing. A future version of this document will specify FalconRS relative to FN-DSA.

The security property considered for signer privacy is the relaxed notion of deniability defined in {{KNTW25}}. This specification does not claim standard signer privacy.

The algorithms in this section operate on abstract keys and signatures. {{falconrs-signature-encoding}} specifies the encoding of signatures. The concrete implementation of the non-signer Gaussian sampler is not specified.

## Parameters

This specification uses the following fixed parameters:

| Parameter | Value |
| --------- | ----- |
| n         | 512    |
| q         | 12289    |
| sigma     | 165.736617183     |
| sigma_min | 1.277833697     |
| sigma_max | 1.8205  |
| salt_len  | 40 |
| eta_prime | 1633  |
| beta_sig_sq | 51052090 |
| sig_len | 1288 |


The standard deviation `sigma`, `sigma_min`, and `sigma_max` are taken from the degree-512 parameter set in {{FALCON}}, Table 3.3.

The salt length `salt_len`, non-signer tailcut parameter `eta_prime`, and ring-signature norm bound follow {{KNTW25}}, Appendix I.1.3.
The norm bound is `beta_sig = 1.1 * sigma * sqrt(3 * n)`.

The integer acceptance bound is `beta_sig_sq = floor(1.1^2 * sigma^2 * 3 * n) = 51052090`.

For this calculation, `sigma` is the exact decimal value specified above.

Implementations MUST use `beta_sig_sq` as the ring-signature acceptance bound. They MUST NOT substitute the acceptance bound used for ordinary Falcon signatures.

This parameter set yields the following sizes:

- Signature length: 1288 octets
- Verification key length: 897 octets

## Notation and Conventions for FalconRS

The following notation is used in this section:

* `R` is the ring of integer polynomials modulo `x^n + 1`: `R = Z[x]/(x^n + 1)`.

* `R_q` is the corresponding ring with coefficients modulo `q`: `R_q = (Z/qZ)[x]/(x^n + 1)`.

* Each polynomial is represented by exactly `n` coefficients, including trailing zero coefficients.

* `a[k]` is the coefficient of `x^k` in a polynomial `a`. Coefficient indices start at zero.

* Polynomial addition, subtraction, and multiplication are performed modulo `x^n + 1`. Coefficients are reduced modulo `q` only where explicitly indicated.

* For a polynomial `a`, `a mod q` is coefficient-wise reduction into `[0, q - 1]`.

* `CenterModQ(a)` is coefficient-wise reduction into `[-6144, 6144]`.

* `NormSq(a_0, ..., a_t)` is the sum of the squares of all coefficients of the specified polynomials: the sum of `a_j[k]^2` over `j = 0, ..., t` and `k = 0, ..., n - 1`.

* `FFT` and `invFFT` are the transforms defined in {{FALCON}}, Section 3.5. These transforms are applied component-wise to vectors and matrices.
Multiplication in FFT representation is pointwise multiplication.

* `Round(a)` is coefficient-wise rounding to the nearest integer. Each coefficient x is mapped to `floor(x + 1/2)`.

* `UniformInteger(a, b)` returns a uniformly distributed integer
  from the inclusive interval `[a, b]`.

* `Bernoulli(p)` returns `1` with probability `p` and `0` otherwise.

`UniformInteger` MUST NOT introduce modulo bias.

The secret basis uses the row-vector convention of {{FALCON}}: `B =[[ g  -f ], [ G  -F ]]`.

The secret polynomials satisfy the NTRU equation `fG - gF = q` in `R`. The corresponding public key is `h = g * f^(-1) mod q`.

## Procedures Imported from Falcon

The procedures in this subsection are imported from {{FALCON}}, Specification v1.2. Algorithm numbers in this document refer to that version.

### FalconKeygen

`FalconKeygen()` invokes {{FALCON}}, Algorithm 4, `Keygen`, with `phi = x^n + 1`, modulus `q`, and the parameters specified in this document.

The procedure returns `(sk, h)`, where `sk = (B_hat, T)`.
`B_hat` is the FFT representation of the secret row basis `B`, and `T` is the Falcon tree normalized using `sigma`.

The supporting procedures are those referenced by {{FALCON}}, Algorithm 4.

### HashToPoint

`HashToPoint(data)` invokes {{FALCON}}, Algorithm 3, with inputs `(data, q, n)`.

The procedure returns a polynomial in `R_q` whose coefficients are in `[0, q - 1]`.

### ffSampling

`ffSampling(t, T)` invokes {{FALCON}}, Algorithm 11, at degree `n`.

The input and output polynomials are in FFT representation. The integer sampler and its supporting procedures are specified in {{FALCON}}, Algorithms 12 through 15.

### EncodePublicKey

`EncodePublicKey(h)` encodes the Falcon public key `h` as specified in {{FALCON}}, Section 3.11.4, using the degree-512 public-key format. The resulting encoding is 897 octets long.

## Ring Ordering and Hashing

This subsection defines the canonical ring ordering and the input encoding used for hashing.

### CanonicalRing

`CanonicalRing` validates and orders a list of two public keys.

~~~
CanonicalRing(keys):

    Input:
        A list of public polynomials keys.

    Output:
        A canonical ring (h_0, h_1), or FAIL.

    if keys contains other than two elements:
        return FAIL

    for h in keys:
        if h does not contain exactly n integer coefficients:
            return FAIL

        if any coefficient is outside [0, q - 1]:
            return FAIL

    e0 := EncodePublicKey(keys[0])
    e1 := EncodePublicKey(keys[1])

    if e0 == e1:
        return FAIL

    if e0 < e1 in lexicographic octet-string order:
        return (keys[0], keys[1])

    return (keys[1], keys[0])
~~~

Lexicographic comparison treats each octet as an unsigned integer in `[0, 255]`.

A ring MUST contain exactly two distinct public keys. Implementations MUST reject a ring that fails the checks above.

### HashRingMessage

`HashRingMessage` hashes the salt `salt`, canonical ring `RL`, and message `msg` to a polynomial.

~~~
HashRingMessage(salt, RL, msg):

    Input:
        A salt of exactly salt_len octets.
        A canonical ring RL = (h_0, h_1).
        An octet-string message msg.

    Output:
        A polynomial c in R_q.

    data := salt
           || EncodePublicKey(h_0)
           || EncodePublicKey(h_1)
           || msg

    return HashToPoint(data)
~~~

The salt and public-key encodings have fixed lengths. The concatenation is therefore unambiguous.

## Preimage Sampling

`PreSample` performs the preimage-sampling operation extracted from {{FALCON}}, Algorithm 10.

The procedure does not generate a salt, hash a message, apply a norm bound, or compress its output. The recursive sampling operation is performed by {{FALCON}}, Algorithm 11.

~~~
PreSample(sk, c):

    Input:
        A Falcon secret key sk = (B_hat, T).
        A target polynomial c in R_q.

    Output:
        Integer polynomials (u, v) in R satisfying

            h*u + v = c mod q,

        where h is the public key corresponding to sk.

    # Recover the integer row basis:

    B := Round(invFFT(B_hat))

    g :=  B[0, 0]
    f := -B[0, 1]
    G :=  B[1, 0]
    F := -B[1, 1]

    c := c mod q
    c_hat := FFT(c)

    t0_hat := -(c_hat * FFT(F)) / q
    t1_hat :=  (c_hat * FFT(f)) / q

    (z0_hat, z1_hat) := ffSampling((t0_hat, t1_hat), T)

    z0 := Round(invFFT(z0_hat))
    z1 := Round(invFFT(z1_hat))

    # Perform the following operations using exact
    # integer polynomial arithmetic.
    u := z0*f + z1*F
    v := c - z0*g - z1*G

    return (u, v)
~~~

An implementation MAY cache the integer basis when the secret key is loaded instead of recovering it on each invocation.

The output order is `(u, v)`. The polynomial `u` corresponds to the second signature polynomial in {{FALCON}}, and `v` corresponds to the first.

The NTRU equation implies:

~~~
h*u + v
= h*(z0*f + z1*F) + c - z0*g - z1*G \\
= c + z0*(h*f-g) + z1*(h*F-G) \\
= c mod q.
~~~

`PreSample` MUST NOT apply the ordinary Falcon signature norm bound. The ring-signature norm test is performed by `FalconRS.Sign`.

{{KNTW25}}, Algorithm 11, writes the same operation as a lattice-point sampler with target `-c_prime` and applies the norm test to `(u_0, u_1, v + c_prime)`. `PreSample(sk, c_prime)` returns that short vector directly as `(u, v)`.

## Non-Signer Contribution Sampling

`SampleContribution` returns a polynomial whose coefficients are independent samples from the centered discrete Gaussian with parameter `sigma`, conditioned on the interval `[-eta_prime, eta_prime]`.

For each coefficient, the target distribution is:

~~~
            exp(-z^2 / (2 * sigma^2))
Pr[z] = ----------------------------------------
        sum_{a=-eta_prime}^{eta_prime}
            exp(-a^2 / (2 * sigma^2))
~~~

for integers satisfying: `-eta_prime <= z <= eta_prime`.

~~~
SampleContribution():

    Output:
        An integer polynomial u in R.

    for k = 0, ..., n - 1:
        repeat:
            z := UniformInteger(-eta_prime, eta_prime)
            p := exp(-(z*z) / (2*sigma*sigma))
        until Bernoulli(p) == 1

        u[k] := z

    return u
~~~

This procedure defines the target distribution. It does not specify a finite-precision implementation of `exp` or `Bernoulli`.

An implementation MAY use another sampling method that realizes the same distribution.

The `SamplerZ` procedure in {{FALCON}}, Algorithm 15, MUST NOT be invoked directly with `sigma` as its standard-deviation input.
That procedure requires its standard-deviation input to lie in `[sigma_min, sigma_max]`.


## Key Generation of FalconRS

`FalconRS.KeyGen` generates a public key and its corresponding secret key.

~~~
FalconRS.KeyGen():

    Output:
        A public key rvk and a secret key rsk.

    (sk, h) := FalconKeygen()

    rvk := h
    rsk := (h, sk)

    return (rvk, rsk)
~~~

The public polynomial included in `rsk` identifies the signer within the canonical ring.

The signing algorithm assumes that its secret key was generated by `FalconRS.KeyGen`. Validation of externally supplied secret-key representations is outside the scope of this section.

## Signature Generation of FalconRS

`FalconRS.Sign` generates a signature for a message and a ring containing the signer's public key.

~~~
FalconRS.Sign(rsk, msg, (rvk_0, rvk_1)):

    Input:
        A secret key rsk = (h_signer, sk).
        An octet-string message msg.
        A pair of public keys (rvk_0, rvk_1).

    Output:
        A signature (salt, u_0, u_1), or FAIL.

    RL := CanonicalRing((rvk_0, rvk_1))

    if RL == FAIL:
        return FAIL

    (h_0, h_1) := RL

    if h_signer == h_0:
        i := 0
    else if h_signer == h_1:
        i := 1
    else:
        return FAIL

    j := 1 - i

    repeat:
        salt := RandomOctets(salt_len)
        c := HashRingMessage(salt, RL, msg)

        u_j := SampleContribution()

        c_prime := (c - h_j*u_j) mod q

        (u_i, v) := PreSample(sk, c_prime)

        if NormSq(u_0, u_1, v) <= beta_sig_sq:
            return (salt, u_0, u_1)
~~~

The signature components `u_0` and `u_1` correspond to the public keys `h_0` and `h_1` in the canonical ring, respectively.
They do not necessarily correspond to the order in which the public keys were supplied by the caller.

If an attempt fails the norm test, the implementation MUST restart the entire attempt.
Each attempt MUST use a fresh salt, a fresh non-signer contribution, and fresh preimage-sampling randomness.

The signer index MUST NOT be included in the signature.

The signing norm test MUST use the integer polynomial `v` returned by `PreSample`, without centered reduction.

## Signature Verification of FalconRS

`FalconRS.Verify` verifies a signature against a message and a ring.

~~~
FalconRS.Verify((rvk_0, rvk_1), msg, sig):

    Input:
        A pair of public keys (rvk_0, rvk_1).
        An octet-string message msg.
        A signature sig.

    Output:
        VALID or INVALID.

    RL := CanonicalRing((rvk_0, rvk_1))

    if RL == FAIL:
        return INVALID

    if sig is not a tuple (salt, u_0, u_1):
        return INVALID

    if salt is not an octet string of length salt_len:
        return INVALID

    for u in (u_0, u_1):
        if u does not contain exactly n integer coefficients:
            return INVALID

    if NormSq(u_0, u_1) > beta_sig_sq:
        return INVALID

    (h_0, h_1) := RL

    c := HashRingMessage(salt, RL, msg)
    v := CenterModQ(c - h_0*u_0 - h_1*u_1)

    if NormSq(u_0, u_1, v) <= beta_sig_sq:
        return VALID
    else:
        return INVALID
~~~

A verifier MUST reject any input that fails a check in this algorithm.

A verifier MUST NOT impose the coefficient bound `eta_prime` on either signature polynomial. That bound defines the non-signer sampling distribution; it is not a verification bound.

The preliminary norm test on `(u_0, u_1)` permits early rejection and does not change the acceptance condition.

## Correctness of FalconRS

For an accepted signing attempt, `PreSample` PreSample returns (u_i, v) satisfying `h_i * u_i + v = c_prime mod q`.
Then `c' = c - h_j * u_j mod q`.
It follows that `c - h_0 * u_0 - h_1 * u_1 = v mod q`.
The verifier reconstructs `v_ver = CenterModQ(v)`, which equals `CenterModQ(c - h_0*u_0 - h_1*u_1)`.
Centered reduction does not increase the absolute value of any integer coefficient. Therefore, `NormSq(u_0, u_1, v_ver) <= NormSq(u_0, u_1, v) <= beta_sig_sq`.

Subject to correct execution of the underlying operations, every signature returned by `FalconRS.Sign` is accepted by `FalconRS.Verify`.

## Implementation Considerations

### Numerical Arithmetic

The FFT and sampling procedures use the conventions of {{FALCON}}.

Implementations MUST recover the intended integer polynomials when converting sampled values from FFT representation. The final computations of `u` and `v` in `PreSample` MUST use exact integer polynomial arithmetic.

An implementation MUST NOT release a signature following a detected numerical failure. Numerical failures MUST NOT be handled by substituting a different sampling distribution.

The floating-point considerations in {{FALCON}}, Sections 2.5.2 and 4.1, also apply to the imported procedures.

### Signature Encoding {#falconrs-signature-encoding}

The abstract signature is

~~~
(salt, u_0, u_1)
~~~

Its encoding is an octet string of the fixed length `sig_len = 1288`. The encoding consists of a header octet, the salt, the two compressed polynomials, and zero padding.

`CompressPoly` encodes one polynomial with the coefficient encoding of {{FALCON}}, Algorithm 17, and pads the result to a whole number of octets.

~~~
CompressPoly(u):

    Input:
        An integer polynomial u in R.

    Output:
        An octet string, or FAIL.

    str := the empty bit string

    for k = 0, ..., n - 1:
        a := |u[k]|

        if a > 2047:
            return FAIL

        if u[k] < 0:
            str := str || 1
        else:
            str := str || 0

        str := str || the 7 least significant bits of a,
                      most significant bit first
        str := str || floor(a / 128) bits of value 0
        str := str || 1

    append bits of value 0 to str until its length
    is a multiple of 8

    return str as an octet string, most significant bit first
~~~

`DecompressPoly` decodes one polynomial from the start of an octet string and returns the number of octets it used.

~~~
DecompressPoly(b):

    Input:
        An octet string b.

    Output:
        An integer polynomial u in R and a length len, or FAIL.

    Read b as a bit string, most significant bit first.
    If a step below reads past the end of b, return FAIL.

    for k = 0, ..., n - 1:
        sign := the next bit
        low := the next 7 bits as an integer,
               most significant bit first

        high := 0
        while the next bit is 0:
            high := high + 1
            if high > 15:
                return FAIL

        a := 128 * high + low

        if a == 0 and sign == 1:
            return FAIL

        if sign == 1:
            u[k] := -a
        else:
            u[k] := a

    len := the number of octets of b that were read,
           counting a partially read octet

    if an unread bit of the last read octet is 1:
        return FAIL

    return (u, len)
~~~

The loop reads the terminating bit of value 1 of each coefficient.

~~~
EncodeSignature(salt, u_0, u_1):

    Output:
        An octet string of length sig_len, or FAIL.

    b_0 := CompressPoly(u_0)
    b_1 := CompressPoly(u_1)

    if b_0 == FAIL or b_1 == FAIL:
        return FAIL

    enc := the octet 0x39 || salt || b_0 || b_1

    if the length of enc exceeds sig_len:
        return FAIL

    append octets of value 0x00 to enc until its length is sig_len
    return enc

DecodeSignature(enc):

    Output:
        A signature (salt, u_0, u_1), or FAIL.

    if the length of enc is not sig_len:
        return FAIL

    if the first octet of enc is not 0x39:
        return FAIL

    salt := the next salt_len octets of enc

    (u_0, len_0) := DecompressPoly(the remaining octets of enc)
    if this fails:
        return FAIL

    (u_1, len_1) := DecompressPoly(the octets of enc after
                                   the first 1 + salt_len + len_0)
    if this fails:
        return FAIL

    if a remaining octet of enc is not 0x00:
        return FAIL

    return (salt, u_0, u_1)
~~~

The header octet `0x39` is `0x30 + log2(n)`, the header of the padded signature format of {{FALCON}}.

`DecodeSignature` accepts exactly one octet string for each signature. A verifier that receives an encoded signature MUST reject it if `DecodeSignature` returns `FAIL`.

A signer that outputs encoded signatures MUST treat a failure of `EncodeSignature` like a failed norm test in `FalconRS.Sign` and restart the signing attempt.

The ordinary Falcon signature length and encoding do not automatically apply to this two-polynomial signature.

# Security Considerations

## Unforgeability

The unforgeability analysis of FalconRS in {{KNTW25}}, Section 6.1.2, follows the analysis of Falcon in {{GJK24b}}. It relies on NTRU and Ring Short Integer Solution (Ring-SIS) assumptions in the classical random oracle model.
Because a FalconRS signature contains a short vector for both ring members, forging one reduces to a larger Ring-SIS instance than forging a Falcon-512 signature. {{KNTW25}} estimates approximately 111 bits of core-SVP security, compared with approximately 120 bits for Falcon-512, and considers this reduction acceptable for the targeted security level.

{{KNTW25}}, Theorem 2, proves that MayoRS is unforgeable in the classical random oracle model, assuming the unforgeability of the MAYO signature scheme {{MAYO}}.

The cited analyses do not establish unforgeability in the quantum random oracle model.

## Deniability

The signer-privacy property that {{KNTW25}} proves for FalconRS and for MayoRS is deniability, not standard signer privacy. Applications MUST NOT interpret a
valid signature as providing a stronger signer privacy guarantee than the applicable analysis establishes.

Deniability holds only if all keys included in the ring have been correctly generated by the key generation algorithm. If a key is generated maliciously or improperly, the ring may include a user who is unable to produce a signature, which can undermine deniability. To achieve deniability, users of this scheme must ensure that key pairs are generated correctly in accordance with the specified key generation algorithm.

The concrete analysis in {{KNTW25}} accounts for particular sampling approximations and tailcuts. Changes to those procedures require a corresponding assessment of the security analysis.

## Side-Channel Leakage

The pseudocode specifies mathematical operations, not constant-time implementation techniques.

Implementations need to protect the secret basis of FalconRS, the trapdoor of MayoRS, sampling randomness, and signer index against side-channel leakage.
The reference procedure for `SampleContribution` is not a complete constant-time implementation specification.

The use of the same external interface for both signer indices does not, by itself, prevent timing, memory-access, or other side-channel leakage.

## Randomness

The security analysis assumes correctly generated randomness.
Implementations MUST NOT reuse sampling randomness between signing attempts or signing operations.

Failure of the random number generator MUST cause the affected operation to fail rather than proceed with predictable randomness.

# IANA Considerations

This document has no IANA actions.

# Acknowledgments
{:numbered="false"}

This document is based on results obtained from a project, JPNP24003, commissioned by the New Energy and Industrial Technology Development Organization (NEDO).

--- back

# MayoRS: A MAYO-Based Two-User Ring Signature Scheme

This appendix specifies MayoRS, the two-user ring signature scheme
described in Section 6.2 of {{KNTW25}}. The scheme uses the trapdoor
generation and preimage sampling procedures of MAYO {{MAYO}}.

The algorithms operate on abstract keys, finite-field vectors,
and signatures. {{mayors-signature-encoding}} specifies the
octet-string encoding of signatures.

## Parameters

This specification uses the following fixed parameters for MayoRS:

| Parameter | Value |
| --------- | ----- |
| lambda    | 128   |
| salt_len  | 24    |
| seed_len  | 32    |
| q         | 16    |
| m         | 69    |
| n         | 69    |
| k         | 9     |
| o         | 9     |

- A positive integer `lambda` specifying the security parameter.
- A positive integer `salt_len` specifying the length of the octet value `salt`.
- A positive integer `seed_len` specifying the length of the octet value `seed`. It equals `2 * lambda / 8`.
- A positive integer `q` specifying the size of a finite field `F_q`.
- A positive integer `m` specifying the number of multivariate quadratic polynomials in the verification key.
- A positive integer `n` specifying the number of variables in the multivariate quadratic polynomials in the verification key.
- A positive integer `k` specifying the whipping parameter.
- A positive integer `o` specifying the dimension of the oil space `O`.

This parameter set yields the following sizes:

- Signature length: 677 octets
- Verification key length: 1569 octets

## Hashing in MayoRS {#mayors-hashing}

`Hash` and `HashSeed` use SHAKE256 {{FIPS202}}. `SHAKE256(data, L)` denotes the first `L` octets of the SHAKE256 output on input `data`.

The hash inputs use the following encodings:

- `EncodeVec(x)` encodes a vector `x` of `len` elements of `F_q` as `ceil(len / 2)` octets. Each element is an integer in `[0, 15]`, as in {{MAYO}}. Octet `i` holds element `2 * i` in its four least significant bits and element `2 * i + 1` in its four most significant bits. If `len` is odd, the four most significant bits of the last octet are zero.
- `DecodeVec(len, b)` returns the vector of the first `len` elements encoded in the octet string `b`.
- `EncodePublicKey(P)` is the compact public key encoding of {{MAYO}}. It has a fixed length.

The two hash functions take tuples of two forms. Each tuple is encoded as an octet string before hashing:

~~~
EncodeRingContext(idx, (P_0, P_1), msg, x):

    Input:
        An index idx in {0, 1}.
        A ring (P_0, P_1).
        An octet-string message msg.
        A vector x of m elements of F_q.

    return idx as one octet
           || EncodePublicKey(P_0)
           || EncodePublicKey(P_1)
           || EncodeVec(x)
           || msg

EncodeSeedContext(0, seed, salt):

    Input:
        An octet string seed of length seed_len.
        An octet string salt of length salt_len.

    return the octet 0x00 || seed || salt
~~~

All components except `msg` have fixed lengths, and `msg` is the last component. The two forms have different lengths. The encoding is therefore unambiguous.

~~~
Hash(tuple):
    return DecodeVec(m, SHAKE256(EncodeRingContext(tuple), ceil(m / 2)))

HashSeed(tuple):
    return SHAKE256(EncodeSeedContext(tuple), seed_len)
~~~

`HashSeed` is only applied to tuples with index 0 and a ring. `Hash` is only applied to tuples with index 1 and a ring, and to tuples `(0, seed, salt)`. The two functions are therefore never applied to the same input.


## Helper Functions

MayoRS depends on the following helper operations:

- `RandomVectorFq(len)` outputs a uniformly random vector in `F_q^len`.
- Hash function `Hash` maps a tuple to an m-dimensional vector over `F_q`. {{mayors-hashing}} defines it.
- Hash function `HashSeed` maps a tuple to an octet string of length `seed_len`. {{mayors-hashing}} defines it.
- Trapdoor generation algorithm `MayoTpdGen` takes no input, requires randomness, and outputs a public map `P: F_q^n -> F_q^m` and a trapdoor `tp`, from which is derived a larger map `P_star: F_q^(k*n) -> F_q^m`;
- Preimage sampling algorithm `MayoPreSmp` takes a trapdoor `tp` and a vector `c`, requires randomness, and outputs a vector `u` with `P_star(u) = c`, or `FAIL`. As in MAYO signing, it samples the vinegar variables and solves a linear system for the oil variables. If the system has no solution, it samples fresh vinegar variables and tries again. It outputs `FAIL` if no attempt succeeds within the number of attempts that {{MAYO}} allows for signing.

## Key Generation of MayoRS

The key generation algorithm takes no input and outputs a verification key `rvk = P` and a signing key `rsk = (P, tp)`.

~~~
MayoRS.KeyGen() -> (rvk, rsk):
    Output:
        A public key rvk and a secret key rsk.

    # Generate P and a trapdoor tp:
    (P, tp) := MayoTpdGen()

    rvk := P
    rsk := (P, tp)
    return (rvk, rsk)
~~~

## Ring Validation

`CanonicalRing` validates and orders a pair of verification keys.

~~~
CanonicalRing((rvk_0, rvk_1)) -> (P_0, P_1) or FAIL:
    for rvk in (rvk_0, rvk_1):
        if rvk is not a well-formed MAYO public key:
            return FAIL

    e0 := EncodePublicKey(rvk_0)
    e1 := EncodePublicKey(rvk_1)

    if e0 == e1:
        return FAIL

    if e0 < e1 in lexicographic octet-string order:
        return (rvk_0, rvk_1)

    return (rvk_1, rvk_0)
~~~

Lexicographic comparison treats each octet as an unsigned integer in `[0, 255]`.

A ring MUST contain exactly two distinct verification keys. The signature components `u_0` and `u_1` correspond to the keys `P_0` and `P_1` of the canonical ring. They do not necessarily correspond to the order in which the caller supplied the keys.

## Signature Generation of MayoRS

The signature generation algorithm takes a signing key `rsk`, a message `msg` to be signed, two verification keys `rvk_0` and `rvk_1` as input and outputs a signature `sig = (salt, seed, u_0, u_1)`, or `FAIL` if the verification key corresponding to `rsk` is not a member of the ring.

~~~
MayoRS.Sign(rsk, msg, (rvk_0, rvk_1)) -> sig or FAIL:
    Input:
        A secret key rsk = (P_signer, tp).
        An octet-string message msg.
        A pair of public keys (rvk_0, rvk_1).

    Output:
        A signature (salt, seed, u_0, u_1), or FAIL.

    RL := CanonicalRing((rvk_0, rvk_1))
    if RL == FAIL:
        return FAIL

    (P_0, P_1) := RL

    if P_signer == P_0:
        i := 0
    else if P_signer == P_1:
        i := 1
    else:
        return FAIL

    j := 1 - i

    salt := RandomOctets(salt_len)

    # t is a random m-dimensional vector over F_q
    t := RandomVectorFq(m)

    ctx := (j, RL, msg, t)
    if j == 0:
        seed := HashSeed(0, RL, msg, t)
        ctx := (0, seed, salt)
    c_j := Hash(ctx)

    # u_j is a random k*n-dimensional vector over F_q
    u_j := RandomVectorFq(k*n)
    ctx := (i, RL, msg, c_j + P_star_j(u_j))
    if i == 0:
        seed := HashSeed(ctx)
        ctx := (0, seed, salt)

    c_i := Hash(ctx)
    u_i := MayoPreSmp(tp, t - c_i)
    if u_i == FAIL:
        return FAIL

    sig := (salt, seed, u_0, u_1)
    return sig
~~~

If `MayoPreSmp` fails, `MayoRS.Sign` MUST NOT output a signature. A caller that invokes `MayoRS.Sign` again obtains an independent attempt with a fresh `salt`, a fresh `t` and a fresh `u_j`.

## Signature Verification of MayoRS

The signature verification algorithm takes verification keys `rvk_0` and `rvk_1`, a message `msg`, and a signature `sig` as input and outputs `VALID` if the signature is accepted and `INVALID` otherwise.

~~~
MayoRS.Verify((rvk_0, rvk_1), msg, sig) -> VALID or INVALID:
    Input:
        A pair of public keys (rvk_0, rvk_1).
        An octet-string message msg.
        A signature sig.

    Output:
        VALID or INVALID.

    RL := CanonicalRing((rvk_0, rvk_1))
    if RL == FAIL:
        return INVALID

    (P_0, P_1) := RL

    if sig is not a tuple (salt, seed, u_0, u_1):
        return INVALID

    if salt is not an octet string of length salt_len:
        return INVALID

    if seed is not an octet string of length seed_len:
        return INVALID

    for u in (u_0, u_1):
        if u is not a vector of k*n elements of F_q:
            return INVALID

    c_0 := Hash(0, seed, salt)
    c_1 := Hash(1, RL, msg, c_0 + P_star_0(u_0))

    if seed == HashSeed(0, RL, msg, c_1 + P_star_1(u_1)):
        return VALID
    else:
        return INVALID
~~~

## Correctness of MayoRS

Let `sig = (salt, seed, u_0, u_1)` be a signature output by `MayoRS.Sign(rsk, msg, (rvk_0, rvk_1))`, and let `RL = (P_0, P_1)` be the canonical ring computed during signing.
`CanonicalRing` is deterministic and does not depend on the order in which the caller supplies the keys. The verifier therefore computes the same `RL` and associates `u_0` and `u_1` with the same keys.

Signature generation succeeds only if `MayoPreSmp` does not return `FAIL`. In that case, the signer's component satisfies `P_star_i(u_i) = t - c_i`, which implies `c_i + P_star_i(u_i) = t`.
Vector addition is performed over `F_q`. `Hash` and `HashSeed` are deterministic, so equal inputs give equal outputs.

Case `i = 0` (and thus `j = 1`): Signature generation computes the following values:

~~~
c_1  = Hash(1, RL, msg, t)
seed = HashSeed(0, RL, msg, c_1 + P_star_1(u_1))
c_0  = Hash(0, seed, salt)
P_star_0(u_0) = t - c_0
~~~

Verification recomputes `c_0 = Hash(0, seed, salt)`, obtaining the same value. Since `c_0 + P_star_0(u_0) = t`, it then computes `c_1 = Hash(1, RL, msg, t)`, which equals the value computed during
signing. The final comparison evaluates `HashSeed(0, RL, msg, c_1 + P_star_1(u_1))`, which is `seed` by definition.

Case `i = 1` (and thus `j = 0`): Signature generation computes the following values:

~~~
seed = HashSeed(0, RL, msg, t)
c_0  = Hash(0, seed, salt)
c_1  = Hash(1, RL, msg, c_0 + P_star_0(u_0))
P_star_1(u_1) = t - c_1
~~~

Verification recomputes `c_0` and `c_1` from the same inputs and obtains the same values. Since `c_1 + P_star_1(u_1) = t`, the final comparison evaluates `HashSeed(0, RL, msg, t)`, which is `seed`.

In both cases, the signature also passes the formatting checks: `salt` and `seed` have lengths `salt_len` and `seed_len`, and `u_0` and `u_1` are vectors of `k*n` elements of `F_q`. Moreover, `DecodeSignature(EncodeSignature(sig))` returns `sig`.

Subject to correct execution of the underlying operations, every signature returned by `MayoRS.Sign` is accepted by `MayoRS.Verify`.
Unlike FalconRS, MayoRS has no norm test. Correctness follows from the closure of the hash chain together with the exact preimage condition guaranteed by `MayoPreSmp`.

## Signature Encoding {#mayors-signature-encoding}

The encoding of a signature `(salt, seed, u_0, u_1)` is an octet string of length `k * n + salt_len + seed_len = 677`.

~~~
EncodeSignature(salt, seed, u_0, u_1):

    x := the vector of 2 * k * n elements of F_q that
         consists of the elements of u_0 followed by
         the elements of u_1

    for idx = 0, ..., k * n - 1:
        b[idx] := x[2 * idx] + 16 * x[2 * idx + 1]

    return b[0] || ... || b[k * n - 1] || salt || seed

DecodeSignature(enc):

    Output:
        A signature (salt, seed, u_0, u_1), or FAIL.

    if the length of enc is not k * n + salt_len + seed_len:
        return FAIL

    for idx = 0, ..., k * n - 1:
        x[2 * idx] := enc[idx] mod 16
        x[2 * idx + 1] := floor(enc[idx] / 16)

    u_0 := the first k * n elements of x
    u_1 := the last k * n elements of x
    salt := the next salt_len octets of enc
    seed := the last seed_len octets of enc

    return (salt, seed, u_0, u_1)
~~~

Each element of `F_q` is an integer in `[0, 15]`, as in {{MAYO}}. `enc[idx]` is octet `idx` of `enc` as an integer in `[0, 255]`. The vector `x` has an even number of elements, so the encoding has no padding bits, and every octet string of the correct length decodes to exactly one signature.

A verifier that receives an encoded signature MUST reject it if `DecodeSignature` returns `FAIL`.


## Security of MayoRS

{{security-considerations}} states the security properties of MayoRS.
