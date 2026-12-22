# FalconRS / MayoRS — firmas de anillo negables de 2 usuarios

Descargado 2026-12-21 a pedido de Emanuel. Local, sin commitear a spacebit.

- `paper/bake-deny-full-version.pdf` — versión completa del paper USENIX Security 2025 (Katsumata, Niot, Tucker, Wiggers).
- `paper/usenixsec2025-artifact-appendix.pdf` — apéndice del artefacto.
- `draft/draft-hashimoto-cfrg-deniable-sigs-00.txt` — borrador IETF 2026-12-16.
- `codigo/ringsign/` — clon de GuilhemN/ringsign, implementaciones C FalconRS (MIT, extiende Falcon) y MayoRS (Apache-2.0, extiende MAYO). Artefacto Zenodo DOI 10.5281/zenodo.15571694.
- `codigo/draft-deniable-sigs/` — clon del repo fuente del borrador IETF, solo texto, licencia de documentos IETF.

## Agujero de MayoRS (issue abierto en el borrador)

Es de especificación, no un ataque: el apéndice no alcanza para implementar MayoRS interoperable.

1. Hash ambiguo: define Hash/HashSeed con una codificación y los llama con otra forma de tupla.
2. Polinomio de reducción de grado 69 no especificado: sin él no se construye el campo de extensión igual que el autor.
3. Clave pública compacta: siguiendo MAYO literal da 1591 bytes, el borrador dice 1569. 22 bytes de diferencia sin explicar.
4. Semillas y empaquetado de matrices sin cerrar.

Un tercero (satokan) implementó Python+Rust eligiendo él esos valores: firma y verifica entre sus dos implementaciones 10/10, pero no prueba interoperabilidad con la intención del autor ni que valgan las estimaciones de seguridad del paper para su polinomio elegido.
