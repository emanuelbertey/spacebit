# Variante 3 del sello: ML-KEM-768 oficial

Las dos variantes de `../kem.c` son propias: parámetros Kyber768
con transformada FO, pero derivación de la matriz A y dominios de
hash nuestros, así que **no** son compatibles por cable con
ML-KEM. Esta carpeta aparte es la variante 3: el sello usa
**ML-KEM-768 oficial (FIPS 203)**, compatible por cable con
cualquier implementación estándar.

## De dónde sale el código

No copiamos código de terceros a este repo. ML-KEM viene como
**submódulo git fijado** en `mlkem-native/`:

- Proyecto: [mlkem-native](https://github.com/pq-code-package/mlkem-native),
  implementación C90 de ML-KEM apoyada por la Post-Quantum
  Cryptography Alliance (Linux Foundation); es la que usan libOQS
  y AWS-LC. Código C probado memoria-seguro con CBMC.
- Licencia: **Apache-2.0 OR ISC OR MIT** (a elección), ver
  `mlkem-native/LICENSE`. Copyright de los autores de
  mlkem-native, indicado en cada archivo suyo.
- Commit fijado: `2ec8aa7` (el submódulo lo registra; para
  actualizarlo hay que mover el puntero a propósito).
- Primer uso: `git submodule update --init` desde la raíz del
  repo (clon shallow, `shallow = true` en `.gitmodules`).

Lo nuestro en esta carpeta es solo la envoltura:

| Archivo | Qué hace |
|---|---|
| `seal_mlkem.h/.c` | sello/apertura de la salida CALLA con ML-KEM-768 |
| `randombytes_os.c` | `randombytes()` que mlkem-native exige al consumidor: entropía del SO (`getrandom`, respaldo `/dev/urandom`) |
| `test_mlkem.c` | vectores oficiales + 1→30 destinatarios |
| `Makefile` | build monolítico del submódulo, backend C portable, nivel 768 |

## Cómo sella

1. Encapsulación ML-KEM-768 contra la clave pública del
   destinatario: ciphertext de **1.088 B** y secreto compartido
   de 32 B. La FO y el rechazo implícito ya vienen dentro de
   FIPS 203.
2. El payload de apertura (92 B: magia `CAL3` | monto 8 | activo
   32 | semilla del blinder 32 | tag 16, mismo formato que
   `../recipient.c`) se enmascara con un stream SHAKE256 claveado
   por el secreto compartido, con etiquetas de dominio propias
   (`calla/mlkem/seal|`, `calla/mlkem/tag|`). La magia y las
   etiquetas distintas hacen que un sello de otra variante nunca
   abra acá.
3. Al abrir: desencapsular (siempre da un secreto; si el
   ciphertext fue alterado, es pseudoaleatorio), desenmascarar,
   y verificar magia, tag y que el compromiso TCom recalculado
   coincide con el de la prueba. Todo se chequea siempre y sale
   un solo bool.

## Tamaños

| | Variante 1 (A fija) | Variante 2 (rho) | Variante 3 (ML-KEM) |
|---|---:|---:|---:|
| Clave pública | 1.152 B | 1.184 B | **1.184 B** |
| Clave privada | sin formato | sin formato | **2.400 B** |
| Ciphertext | 1.088 B | 1.088 B | **1.088 B** |
| Sello total | 1.180 B | 1.180 B | **1.180 B** |
| Compatible FIPS 203 | no | no | **sí** |

El sello total no cambia: 1.088 B de ciphertext + 92 B de
payload en las tres variantes.

## Probado

`make test` en esta carpeta:

- Vectores oficiales de mlkem-native (`examples/basic` del
  submódulo), vía API determinista: keygen, encapsulación y
  desencapsulación dan exactamente pk/sk/ct/secreto esperados.
- 1 entrada → 30 salidas a 30 claves ML-KEM-768 distintas,
  prueba CALLA verificada: **30/30 reconocieron solo la suya**
  con su monto, **0 falsos en 900 intentos**.
- Forjados rechazan: byte del ciphertext, byte del payload y
  monto mentiroso sellado por el emisor.
- También limpio bajo ASan+UBSan.

Ojo: el sello sigue siendo un agregado nuestro; el paper CALLA
no trae sello ni Kyber/ML-KEM, solo la prueba de montos. Lo
oficial acá es el mecanismo de encapsulación, no el diseño del
sello completo.
