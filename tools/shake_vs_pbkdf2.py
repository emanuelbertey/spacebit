#!/usr/bin/env python3
"""SHAKE256 vs PBKDF2-HMAC-SHA256: 100 bloques de 1 KiB (100 KiB).

SHAKE256: un XOF del que se toman 100 bloques contiguos de 1024 bytes.
PBKDF2: 200000 iteraciones POR BLOQUE, con sal dependiente del indice,
        de modo que se completan 100 KiB de a 1 KiB (no un solo
        pbkdf2_hmac con dklen=102400).

Se mide ademas el XOR (cifrado) de 100 KiB de plaintext con cada flujo.
"""
import hashlib
import json
import pathlib
import time

BLOCKS = 100
BLOCK = 1024
TOTAL = BLOCKS * BLOCK
ITER = 200_000
PASSWORD = b"au-demo-pass"
SALT = b"au-demo-salt"


def shake_blocks():
    """100 bloques contiguos del XOF SHAKE256."""
    xof = hashlib.shake_256(PASSWORD + SALT)
    bloques = []
    t0 = time.perf_counter()
    for i in range(BLOCKS):
        # digest(n) devuelve el prefijo de n bytes; se toma solo el bloque i.
        salida = xof.digest((i + 1) * BLOCK)
        bloques.append(salida[i * BLOCK:(i + 1) * BLOCK])
    elapsed = time.perf_counter() - t0
    return b"".join(bloques), elapsed


def pbkdf2_blocks():
    """100 bloques de 1024 bytes con 200000 iteraciones cada uno."""
    bloques = []
    t0 = time.perf_counter()
    for i in range(BLOCKS):
        sal = SALT + i.to_bytes(4, "little")
        bloques.append(hashlib.pbkdf2_hmac("sha256", PASSWORD, sal,
                                           ITER, dklen=BLOCK))
    elapsed = time.perf_counter() - t0
    return b"".join(bloques), elapsed


def cifrar(flujo, plaintext):
    t0 = time.perf_counter()
    salida = bytes(a ^ b for a, b in zip(flujo, plaintext))
    return salida, time.perf_counter() - t0


def main():
    plaintext = bytes(((i * 7 + 3) & 0xFF) for i in range(TOTAL))

    shake_stream, t_shake = shake_blocks()
    pb_stream, t_pbkdf2 = pbkdf2_blocks()

    shake_ct, t_shake_xor = cifrar(shake_stream, plaintext)
    pb_ct, t_pb_xor = cifrar(pb_stream, plaintext)

    # Comprobaciones basicas de longitud, bloques y determinismo.
    shake_otra, _ = shake_blocks()
    pb_otra, _ = pbkdf2_blocks()

    out = {
        "bloques": BLOCKS,
        "tamano_bloque": BLOCK,
        "total_bytes": TOTAL,
        "pbkdf2_iteraciones_por_bloque": ITER,
        "shake256": {
            "segundos": round(t_shake, 4),
            "xor_segundos": round(t_shake_xor, 4),
            "sha256_flujo": hashlib.sha256(shake_stream).hexdigest(),
            "sha256_cifrado": hashlib.sha256(shake_ct).hexdigest(),
            "longitud": len(shake_stream),
            "determinista": shake_stream == shake_otra,
        },
        "pbkdf2": {
            "segundos": round(t_pbkdf2, 4),
            "xor_segundos": round(t_pb_xor, 4),
            "sha256_flujo": hashlib.sha256(pb_stream).hexdigest(),
            "sha256_cifrado": hashlib.sha256(pb_ct).hexdigest(),
            "longitud": len(pb_stream),
            "determinista": pb_stream == pb_otra,
        },
        "flujos_distintos": shake_stream != pb_stream,
        "ratio_pbkdf2_sobre_shake": round(t_pbkdf2 / t_shake, 2)
        if t_shake else None,
        "ok": (len(shake_stream) == TOTAL and len(pb_stream) == TOTAL and
               shake_stream == shake_otra and pb_stream == pb_otra and
               shake_stream != pb_stream),
    }

    destino = pathlib.Path("shake_pbkdf2.json")
    destino.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
