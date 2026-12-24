# CoBaLiOn-RS — resumen y auditoría

Paper: **CoBaLiOn-RS: Code-Based Linkably-Optional Ring Signatures**,
Tran Ngo, Edoardo Persichetti, Freeman Slaughter.
ePrint 2026/3482, 19-12-2026, 27 páginas. Copia en `paper.pdf`
(espejo opencryptology; ePrint directo bloquea con Cloudflare).

## Qué es

Firma de anillo poscuántica **basada en códigos**, no retículos.
Firmás anónimo dentro de un anillo de N claves públicas.
Enlace opcional: dos firmas con la misma clave no se pueden unir,
salvo que quien firmó muestre la conexión.

Seguridad: nivel I NIST, problema de decodificación de síndrome
restringido, errores restringidos estilo CROSS, protocolo CVE.

No firma montos como MatRiCT: solo mensaje.

## Tamaños

Firma logarítmica: 13,55 + 0,9·log₂(N) kB, nivel I.

| anillo N | firma |
|---:|---:|
| 2 | 14,45 kB |
| 50 | 18,63 kB |
| 100 | 19,53 kB (fórmula completa: 19,88 kB) |
| 1000 | 22,52 kB |

Comparación: MatRiCT Plus anillo 50 ≈ 289 kB.

Clave pública: 2λ + N·(n−k)·log₂q bits; N=100 → 3.404 B.
Clave secreta: m·log₂z = 175 bits, o semilla 2λ.
Tag: (n−k)·log₂q = 270 bits.

Ojo costo: **solo el tamaño es logarítmico**. Firmar cuesta τ·N
hashes y verificar w·N: con N=100, 51.200 y 48.400 compromisos
de hoja. Sin tiempos medidos en el paper.

## Lo que el paper define bien

| Pieza | Estado |
|---|---|
| Algoritmos | Completos: Alg. 3/4 interactivos, 5/6 lineal sign/verify, 7/8 logarítmico sign/verify, 9 KeyGen/Sign/Verify/Link |
| Parámetros nivel I | Exactos: λ=128, q=509, n=98, k=68, z=127, m=25, d=38, τ=512, w=484 |
| Niveles III/V | λ=192: n=138,k=94,m=40,τ=512,w=463 · λ=256: n=188,k=130,m=48,τ=642,w=575 |
| Error por ronda | q/(2(q−1)) = 0,501; con peso fijo w, εKZ ≤ 2⁻¹²⁸ |
| Seguridad | Pruebas ROM completas: anonimato, linkability, nonframeability |

## Huecos: decisiones nuestras obligatorias

El paper **no es una especificación cerrada**: no hay código, ni
vectores de test, ni hash concreto, ni serialización.

| Hueco | Qué falta |
|---|---|
| Hash/XOF | `com(·)`, FS1, FS2, PRNG: ningún algoritmo nombrado |
| Muestreo β ∈ Fq* y b peso w | Cómo se derivan del hash: no especificado |
| Base de G | Vectores a₁..aₘ del subgrupo: cómo se generan, no dice |
| Generador g de orden 127 | Valor concreto: no dado |
| Matrices H, T | "Desde semillas públicas, forma sistemática": expansión sin definir |
| SeedTree/SeedPath/Merkle | Nombrados, no definidos; se puede copiar maquinaria CROSS |
| Serialización | Solo tamaños ideales bit-packed, sin formato de bytes |
| Relleno N potencia de 2 | Síndrome dummy: valor no fijado |
| Digest rtS del anillo | Usado en FS1/FS2, nunca definido |
| Vectores de test | Ninguno. Código: ninguno, trabajo futuro |

## El hueco más grande: opt-in

El Alg. 10 OptLink es **solo interactivo y con errores Hamming**
Bₙ(t), con t ni siquiera fijado. No hay versión restringida CROSS,
ni Fiat-Shamir, ni parámetros, ni tamaños para opt-in.
Implementarlo no interactivo es diseño nuestro entero.
Con la misma T, el tag enlaza solo; el opt-in exige T distinta
por anillo.

## Riesgos declarados

- Supuestos 1 y 4 son **nuevos de este paper**, no R-SDP estándar.
- Pruebas solo ROM clásico; QROM queda futuro.
- Parámetros con estimador actual: key recovery 2¹⁴⁸ clásico,
  2⁷⁴ con Grover total supuesto.

## Veredicto

**Sí, se puede implementar, pero como variante nuestra.**
Protocolo sólido y parámetros exactos, viable apoyándonos en la
maquinaria CROSS pública, pero hash, muestreo, base de G, H/T,
árboles y serialización son decisiones nuestras, y el opt-in hay
que diseñarlo. No sería compatible con una implementación futura
de los autores.

Auditoría: 2026-12-24, a pedido de Emanuel.
