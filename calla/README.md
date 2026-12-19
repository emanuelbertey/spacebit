# CALLA en C (activos confidenciales post-cuánticos)

Implementación en C11, hecha el 2026-12-18 a partir del paper y la
especificación Lean pública de **CALLA** (Blockstream Research,
activos confidenciales post-cuánticos para Liquid):

- Repo: https://github.com/BlockstreamResearch/calla
- Paper: ePrint 2026/3211

Ese repo no publica código ejecutable (solo paper, README y la
verificación formal en Lean); esta carpeta es una implementación
propia desde esa especificación, primero prototipada en Python y
después pasada a C. No se copió ni se ejecutó código de ellos.

## Qué hace y qué no hace

CALLA **esconde montos y tipos de activo** y prueba que las cuentas
cierran: 1 entrada → N salidas a N claves distintas, la red verifica
que entrada = suma de salidas sin ver ningún monto. Cada salida va
sellada a la clave pública del destinatario (MLWE tipo Kyber512,
860 B por sello), así solo él abre y sabe cuánto recibió.

CALLA **no es firma de anillo**: no esconde quién gasta y no tiene
auditor. Eso, en este repo, lo hacen `auditor/` (Au) y `plus/`
(Plus), derivados de MatRiCT. CALLA es la capa de montos; la firma
de quién gasta es otra capa.

## Qué incluye

TCom truncado, lookup/balance por sum-check, compromiso ABDLOP
antes de los desafíos, argumento LNP22 con rechazo bimodal exacto,
y sello MLWE tipo Kyber512 a la clave de cada destinatario.
Archivos chicos, uno por responsabilidad, ninguno cerca de
1000 líneas:

| Archivo | Qué hace |
|---|---|
| `calla.h` | parámetros, tipos, aritmética de campo inline |
| `common.c` | SHAKE256 propio, streams deterministas, packing base q, RNG |
| `entries.c` | entradas, TCom, cocientes |
| `layout.c` | layout del testigo, MLE, Lagrange |
| `sumcheck.c` | probador sum-check (lookup + balance) |
| `eval_constraints.c` | restricciones y, y_eta, G(ζ) para LNP22 |
| `ring.c` | R_q: convolución exacta + NTT 3 primos y CRT |
| `abdlop.c` | compromiso ABDLOP, parámetros, packing de z |
| `lnp22.c` | argumento LNP22 (Algoritmo 7) |
| `nucleus.c` | prove_full / verify_full |
| `kem.c` | PKE MLWE tipo Kyber512 (du=10, dv=4) |
| `recipient.c` | sello de salida a la clave del destinatario |
| `main.c` | tests y bench |
| `test_bits.c` | bits promedio y destinatarios a 2/10/30 salidas |

Compilar y probar (gcc, `-O3 -march=native`, zlib):

```bash
make test    # tests completos + bench
make bits    # bits promedio y montos por destinatario
```

## Parámetros y números medidos

Parámetros: q = 2^34+1245, d = 128, κ = 8, r = 11, ρ std 3,
dígitos centrados base 16. El paper no publica sus parámetros
concretos de ABDLOP/LNP22; estos fueron elegidos y estimados acá.

Estimación core-SVP (clásico 0,292·b, cuántico 0,265·b): el MLWE
de hiding estima **128 bits clásicos / 116 cuánticos**, como el
paper; el binding MSIS queda muy por encima. Subir κ baja el MLWE
(más muestras para el atacante), por eso κ quedó en 8 y subieron
r (8 → 11) y ρ (2 → 3).

Medido en una VM compartida, mediana de 3 por caso:

| Caso | Probar | Verificar | Prueba | Paper (M3 Pro) |
|---|---:|---:|---:|---:|
| 1 → 2 | ~60 ms | ~10 ms | 16.518 B | 16,3 KB, 4,0 ms |
| 1 → 10 | ~95 ms | ~19 ms | 22.744 B | ≈24,3 KB, 7,4 ms |
| 1 → 30 | ~352 ms | ~44 ms | 39.303 B | ≈44,3 KB, 15,7 ms |

Crecimiento: ~814 B de prueba por salida extra, más 860 B de
sello por destinatario. La tabla del paper es solo prueba, sin
sellos.

## Probado

- Honesta acepta en 1→2, 1→10, 1→30 y multi-activo 3→12.
- Forjadas rechazan: y alterado, z alterado, t_A alterado.
- 1 entrada → 10 salidas a 10 claves distintas: cada destinatario
  reconoció exactamente la suya con su monto, 0 falsos positivos
  en 100 intentos; a 30 salidas, 30/30 y 0 falsos en 900. Sellos
  forjados (ciphertext, payload, monto mentiroso) rechazan; un
  destinatario gastó su salida como entrada de una transacción
  1→2 nueva, verificada.
- También pasó bajo ASan+UBSan sin errores.

## Límites honestos

- **No se afirma nivel global de 128 bits.** El MLWE estima
  128/116, pero los desafíos del sum-check van en F_q y no en
  F_{q^4} como en el paper: solidez ~2^-28 por consulta. Es la
  desviación principal a corregir.
- El sello es PKE MLWE crudo tipo Kyber512, sin transformada FO:
  no se afirma seguridad CCA.
- Aleatoriedad: splitmix64 sembrado en los tests; en producción
  habría que sembrarlo del sistema operativo.
- Los tests son de comportamiento, no prueba formal de seguridad.
  Hace falta auditoría externa antes de usar dinero real.
