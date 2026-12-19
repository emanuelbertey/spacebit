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
sellada a la clave pública del destinatario (MLWE parámetros Kyber768 con
transformada FO, 1.180 B por sello), así solo él abre y sabe cuánto recibió.
Ojo: **el sello es un agregado nuestro**; el paper CALLA no trae sello ni
Kyber, solo la prueba de montos. Cómo le llega el monto a cada destinatario
queda fuera del paper, y acá se resuelve sellándolo a su clave.

CALLA **no es firma de anillo**: no esconde quién gasta y no tiene
auditor. Eso, en este repo, lo hacen `auditor/` (Au) y `plus/`
(Plus), derivados de MatRiCT. CALLA es la capa de montos; la firma
de quién gasta es otra capa.

## Qué incluye

TCom truncado, lookup/balance por sum-check, compromiso ABDLOP
antes de los desafíos, argumento LNP22 con rechazo bimodal exacto,
y sello MLWE parámetros Kyber768 con FO a la clave de cada destinatario. Todos
los desafíos del sum-check (γ, τ, θ, λ, ξ, λ_bal, λ_inv, ξ_inv,
ε, ζ) viven en **F = F_{q^4} = F_q[X]/(X^4 + 2)**, como en el
paper (sección 2); X^4 + 2 es irreducible sobre F_q (verificado:
x^(q^4) = x y gcd(x^(q^2) − x, X^4 + 2) = 1). η, máscaras,
coeficientes de G, σ_G, valores de ronda e y/y_η/G(ζ) son
elementos de F, comprometidos en m como 4 coeficientes F_q cada
uno; las tres ecuaciones de evaluación sobre F se descomponen
en 12 restricciones lineales sobre F_q para LNP22.
Archivos chicos, uno por responsabilidad, ninguno cerca de
1000 líneas:

| Archivo | Qué hace |
|---|---|
| `calla.h` | parámetros, tipos, aritmética de campo inline |
| `common.c` | SHAKE256 propio, streams deterministas, packing base q, RNG |
| `ext.c` | campo extensión F = F_{q^4} = F_q[X]/(X^4+2), desafíos |
| `entries.c` | entradas, TCom, cocientes |
| `layout.c` | layout del testigo, MLE, Lagrange |
| `sumcheck.c` | probador sum-check (lookup + balance) |
| `eval_constraints.c` | restricciones y, y_eta, G(ζ) para LNP22 |
| `ring.c` | R_q: convolución exacta + NTT 3 primos y CRT |
| `abdlop.c` | compromiso ABDLOP, parámetros, packing de z |
| `lnp22.c` | argumento LNP22 (Algoritmo 7) |
| `nucleus.c` | prove_full / verify_full |
| `kem.c` | PKE MLWE k=3 tipo Kyber768 (eta1=eta2=2, du=10, dv=4), dos variantes de matriz A |
| `fo.c` | transformada Fujisaki-Okamoto: re-cifrado y rechazo implícito |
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
| 1 → 2 | ~0,2–0,3 s | ~20 ms | 22.516 B | 16,3 KB, 4,0 ms |
| 1 → 10 | ~0,4–0,6 s | ~40–90 ms | 29.510 B | ≈24,3 KB, 7,4 ms |
| 1 → 30 | ~1,4–2,5 s | ~120–180 ms | 48.208 B | ≈44,3 KB, 15,7 ms |

(Tiempos con variación por carga de la VM compartida; tamaños
exactos de la corrida de test.) La prueba creció respecto de la
versión con desafíos en F_q (39.303 B a 30): las rondas, σ_G,
y/y_η/G(ζ) y el mensaje m comprometido ahora llevan elementos
de F_{q^4} (4 coeficientes cada uno), como en el paper.
Crecimiento: ~920 B de prueba por salida extra entre 2 y 30
salidas, más 1.180 B de sello por destinatario (tx 1→30 con sellos: 83.608 B). La tabla del
paper es solo prueba, sin sellos.

## Las variantes del sello

Hay una **tercera variante en carpeta aparte**, [`mlkem/`](mlkem/README.md):
ML-KEM-768 oficial (FIPS 203) vía
[mlkem-native](https://github.com/pq-code-package/mlkem-native) como
submódulo git fijado (Apache-2.0 OR ISC OR MIT, sin copiar su código a
este repo). Esa sí es compatible por cable con ML-KEM estándar:
pk 1.184 B, privada 2.400 B, ciphertext 1.088 B, sello 1.180 B igual
que las otras dos. Probada con los vectores oficiales de mlkem-native
y 1→30 destinatarios (30/30 solo la suya, 0 falsos en 900); detalle
en [`mlkem/README.md`](mlkem/README.md). Las dos de abajo son las
propias, en esta carpeta.

La matriz **A es pública** en Kyber: lo secreto es el vector chico `s` de
cada llave, y la pública es `t = A·s + error`. Conocer A no ayuda a sacar
`s` (eso es el problema MLWE). Las variantes difieren solo en de dónde
sale A; ambas usan parámetros Kyber768 y transformada FO, y el sello
mide lo mismo (1.180 B) en las dos. Se elige al generar la llave:
`kem_keygen_variant(rng, &key, KEM_FIXED_A | KEM_STANDARD_RHO)`
(`kem_keygen` a secas es la variante fija).

| Variante | A | Clave pública | Sello |
|---|---|---:|---:|
| `KEM_FIXED_A` | una sola, compartida, derivada de una etiqueta fija | **1.152 B** | 1.180 B |
| `KEM_STANDARD_RHO` | una por llave, derivada de su semilla `rho` | **1.184 B** | 1.180 B |

- **Fija compartida**: ahorra los 32 B de semilla en cada clave pública.
  El precio: no es el estándar, y si algún día aparece un ataque contra
  esa A concreta, sirve contra todas las llaves a la vez.
- **Estándar con rho**: cada llave genera su `rho` de 32 B al azar, la
  lleva en la clave pública (1.152 + 32 = 1.184 B, como la clave de
  encapsulación ML-KEM-768) y su A sale de ahí. Un ataque contra una A
  no toca a las demás. Honestidad sobre el alcance: la derivación acá es
  un stream SHAKE256 por rechazo sobre `etiqueta | rho`, no el muestreo
  XOF SHAKE128 con índices de FIPS 203, así que es compatible en
  parámetros y tamaños, **no por cable** con ML-KEM: un programa ML-KEM
  estándar no abre estos sellos. Al escanear sellos ajenos, cada clave
  candidata re-deriva su A (con caché de la última usada).

## Probado

- Honesta acepta en 1→2, 1→10, 1→30 y multi-activo 3→12.
- Forjadas rechazan: y alterado, z alterado, t_A alterado.
- 1 entrada → 10 salidas a 10 claves distintas: cada destinatario
  reconoció exactamente la suya con su monto, 0 falsos positivos
  en 100 intentos; a 30 salidas, 30/30 y 0 falsos en 900. Esto en
  **las dos variantes** del sello (`make bits` corre 2/10/30 con A fija
  y con rho por llave: pk 1.152 B y 1.184 B, sello 1.180 B en ambas).
  Sellos
  forjados (ciphertext, payload, monto mentiroso) rechazan; un
  destinatario gastó su salida como entrada de una transacción
  1→2 nueva, verificada.
- También pasó bajo ASan+UBSan sin errores.

## Límites honestos

- **Solidez del sum-check**: con desafíos en F_{q^4} el error
  por consulta es ~(μ·(β+2) + μ + μ' + 2)/q^4 ≈ 2^-128 (μ = 13
  a 30 salidas), ya no el ~2^-28 de la versión en F_q. El
  eslabón débil pasa a ser el MLWE de hiding estimado en
  128 clásicos / 116 cuánticos; no se afirma un nivel global
  mayor que eso, y la estimación es del modelo core-SVP, no una
  prueba.
- El sello usa parámetros Kyber768 (~164 bits cuánticos) con
  transformada FO: al abrir se re-cifra y se compara el ciphertext
  completo; si no coincide, rechazo implícito sin señalar error
  (seguridad CCA en el modelo estándar para este tipo de PKE).
  No es compatible por cable con FIPS 203 (derivación de A y dominios
  de hash propios, en las dos variantes) y no se afirma constant-time.
  El sello en sí es agregado nuestro: el paper CALLA no lo trae.
- Aleatoriedad: splitmix64 sembrado en los tests; en producción
  habría que sembrarlo del sistema operativo.
- Los tests son de comportamiento, no prueba formal de seguridad.
  Hace falta auditoría externa antes de usar dinero real.
