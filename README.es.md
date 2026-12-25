# splicefuzz

[English](README.md) | **Español**

Un fuzzer de caja gris guiado por cobertura para programas en C y C++ en Linux, con el motor escrito desde cero en Rust. Está pensado para ejecutar un programa con muchas entradas mutadas, guardar las que llegan a código nuevo y agrupar por causa los fallos que encuentra.

El nombre viene de *splicing*, la mutación que une el principio de una entrada con el final de otra.

## Estado

**Aquí todavía no hay un fuzzer.** La 0.1.0 es la primera versión publicada, y solo ejecuta un programa una vez. Lo que funciona hoy:

- `splicefuzz repro` ejecuta un programa una vez con una entrada, dice cómo terminó (código de salida, señal o tiempo agotado) y lee el informe de AddressSanitizer que haya dejado.
- `splicefuzz doctor` dice qué ofrece la máquina: kernel, namespaces, Landlock, volcados de memoria, clang y sus sanitizers.
- El parser de informes de AddressSanitizer es una biblioteca aparte, [`splicefuzz-triage`](crates/splicefuzz-triage), que trata el informe como texto hostil.

El target todavía no se encierra: ejecuta solo programas de confianza, o hazlo en una máquina desechable. Para probarlo desde el código fuente solo hace falta Docker:

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh clang -g -fsanitize=address testing/programs/heap-overflow.c -o target/heap-overflow
./dev.sh cargo run --quiet --package splicefuzz-cli -- repro --no-core README.md -- target/heap-overflow
./dev.sh cargo run --quiet --package splicefuzz-cli -- doctor
```

`repro` termina con 0 si la ejecución no es un hallazgo, 1 si el target falló o agotó el tiempo, 2 si se rechazaron los argumentos o la entrada, 3 si el target no se puede ejecutar, y 4 si falló el sistema o el veredicto no es de fiar. En [`docs/cli.md`](docs/cli.md) (en inglés) están todas las opciones y un ejemplo de cada salida.

Las decisiones de las que parte el proyecto están en [`docs/adr`](docs/adr/README.md), y las amenazas que tiene que resistir, en [`docs/threat-model.md`](docs/threat-model.md) (ambos en inglés). Todo lo que va más allá de la 0.1.0 es diseño y plan, y se describe a continuación.

| Versión | Qué añade |
| --- | --- |
| v0.1.0 | `repro`, que ejecuta un target una vez y da un veredicto tipado; un parser de informes de AddressSanitizer; un primer `doctor`; y el pipeline de release: build reproducible, lista de materiales y procedencia firmada |
| v0.2.0 | Un fuzzer ciego y reproducible: generador de azar propio, mutaciones guardadas como datos y el linaje de cada entrada |
| v0.3.0 | Cobertura: el runtime en C, `splicefuzz cc` y `showmap` con archivo y línea |
| v0.4.0 | El forkserver y el modo persistente, con el protocolo especificado y los primeros targets hostiles |
| v0.5.0 | Planificación, splice, diccionarios, recorte y minimización del corpus, con una tabla de ablación |
| v0.6.0 | Comparaciones: los operandos observados durante la ejecución guían las mutaciones |
| v0.7.0 | Triage: grupos de fallos, severidad y CWE, minimización que conserva el mismo error e informes en Markdown, JSON y SARIF |
| v0.8.0 | Encierro del target y del motor, límites de recursos y campañas que sobreviven a que las maten |
| v0.9.0 | La evaluación frente a AFL++ y libFuzzer, con sus datos crudos, y la tabla de lo que detiene al fuzzer |
| v1.0.0 | Un modo para CI con una acción de GitHub y una campaña sobre proyectos reales |

## Instalar y verificar

Cada [versión publicada](https://github.com/santyxswc/splicefuzz/releases) trae un binario estático para Linux en x86-64. No hay que instalarlo ni necesita bibliotecas. Con la [CLI de GitHub](https://cli.github.com) y la sesión iniciada:

```sh
archive=splicefuzz-0.1.0-x86_64-unknown-linux-musl.tar.gz
gh release download v0.1.0 --repo santyxswc/splicefuzz --pattern "$archive" --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$archive" --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml
tar -xzf "$archive"
```

`gh attestation verify` falla si el archivo no lo construyó el workflow de release de este repositorio. Junto al binario, `licenses/` trae las licencias de los crates de terceros con los que se construye. En [`docs/supply-chain.md`](docs/supply-chain.md) (en inglés) se explica cómo verificar sin conexión, cómo comprobar la lista de materiales, cómo construir tú mismo el mismo archivo y qué no cubren estas comprobaciones.

## Cómo está diseñado

`splicefuzz cc` compila el target con el clang de serie y le enlaza un runtime pequeño en C, que numera las aristas del programa y las cuenta en memoria compartida. El motor elige una entrada del corpus, la muta y ejecuta el target con un forkserver o en un bucle persistente. Si la ejecución tocó una arista, o un rango de cuentas, que no se había visto, la entrada pasa al corpus. Los fallos se confirman en un proceso limpio, se agrupan por su firma y se reducen a una entrada pequeña que sigue provocando el mismo error.

- **El target se trata como hostil.** El proceso que lee lo que escribe el target no tiene permisos para lanzarlo, y el que lo lanza no lee nada de él. El motor nunca juzga memoria que el target todavía pueda cambiar ([ADR 0009](docs/adr/0009-target-is-hostile.md)).
- **El motor no puede mirar el reloj.** Se construye sin la biblioteca estándar y recibe de fuera la hora y el azar. En modo determinista, la misma semilla de azar debe dar el mismo corpus ([ADR 0007](docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md)).
- **`unsafe` vive en un solo crate**, y cada bloque quedará registrado con la razón por la que es correcto.
- **Cada arista tiene su propio byte.** El mapa mide lo que el programa necesita, así que no hay colisiones y un programa pequeño no paga por un mapa grande ([ADR 0005](docs/adr/0005-numbered-guards-and-exact-map.md)).
- **Linux primero, con las costuras para otros sistemas abiertas** ([ADR 0010](docs/adr/0010-one-platform-now-seams-for-the-others.md)).

## En qué se diferencia de otros fuzzers

No pretende ganarles. Para buscar errores en producción hoy, usa uno de estos:

- **[AFL++](https://github.com/AFLplusplus/AFLplusplus)** es la referencia. Admite muchos más tipos de target y tiene años de uso detrás. splicefuzz aprende de su diseño, lo reconoce y no copia nada de su código ([ADR 0003](docs/adr/0003-aflpp-as-design-reference.md)).
- **[LibAFL](https://github.com/AFLplusplus/LibAFL)** es una biblioteca para construir fuzzers en Rust, y la opción correcta para quien necesite uno. splicefuzz escribe su propio motor porque el motor es justo lo que estudia ([ADR 0002](docs/adr/0002-own-engine-instead-of-libafl.md)).
- **[libFuzzer](https://llvm.org/docs/LibFuzzer.html)** viene con clang y corre dentro del proceso del target. splicefuzz aspira a aceptar los mismos harnesses y a dejar el fuzzer en otro proceso.

Lo que este proyecto quiere aportar son mediciones: cuánto vale cada mecanismo cuando se apaga, qué obstáculos detienen al fuzzer, y a qué distancia queda de AFL++ y por qué.

Estos son objetivos para la 1.0. Todavía no se ha alcanzado ni medido ninguno.

| Objetivo | Umbral |
| --- | --- |
| O1. Velocidad | En un núcleo, con los mismos targets y la misma máquina: al menos el 80 % de las ejecuciones por segundo de AFL++ con forkserver, y al menos el 50 % en modo persistente |
| O2. Cobertura | A las 6 horas, con 10 repeticiones sobre cinco targets de FuzzBench: una mediana de al menos el 85 % de la cobertura de AFL++ en cuatro de los cinco, medida en un binario neutral |
| O3. Errores reales | Al menos tres de cada cuatro CVE conocidos en versiones fijadas, cada uno encontrado en más de la mitad de 10 repeticiones de una hora, con el tiempo de AFL++ al lado. Todos los errores plantados, en 10 de 10 y dentro de su presupuesto |
| O4. Triage | Ningún grupo de fallos mezcla dos errores. Cada error cae en tres grupos como mucho, con mediana de uno. La minimización nunca cambia una entrada de grupo |

Si un objetivo no se cumple, se publicará el número real con su explicación. No se cambiarán los targets para que cuadre.

## Lo que la 1.0 no hará

Ni Windows, ni macOS, ni arm64. Ni binarios sin código fuente, ni targets en lenguajes distintos de C y C++. Tampoco una interfaz de terminal completa, compatibilidad con binarios compilados para AFL++ ni intercambio de entradas entre instancias. No detectará memoria sin inicializar ni fugas. La lista completa, con los motivos, está en el [ADR 0001](docs/adr/0001-scope-of-1-0.md).

El encierro del target será defensa en profundidad, no una frontera demostrada. La severidad de un fallo será una heurística, no una prueba de que se pueda explotar.

## Contribuir y seguridad

Los errores, las preguntas y las propuestas van al [gestor de incidencias](https://github.com/santyxswc/splicefuzz/issues). En [`CONTRIBUTING.md`](CONTRIBUTING.md#reporting-bugs) se explica qué incluir en un reporte y cómo se hacen los cambios. Las vulnerabilidades se reportan en privado, como indica [`SECURITY.md`](SECURITY.md). Los cambios entre versiones están en [`CHANGELOG.md`](CHANGELOG.md). Los tres documentos están en inglés.

## Uso responsable

Haz fuzzing solo de software que tengas autorización para probar, en tu propia máquina y nunca contra servicios ajenos. Lo que encuentres en software de terceros, repórtalo en privado a quienes lo mantienen antes de publicarlo. Acceder a sistemas sin permiso es delito en casi todas partes; en Colombia, la Ley 1273 de 2009.

## Licencia

[Apache-2.0](LICENSE).
