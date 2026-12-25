# splicefuzz

[English](README.md) | **Español**

Un fuzzer de caja gris guiado por cobertura para programas en C y C++ en Linux, con el motor escrito desde cero en Rust. Está pensado para ejecutar un programa con muchas entradas mutadas, guardar las que llegan a código nuevo y agrupar por causa los fallos que encuentra.

El nombre viene de *splicing*, la mutación que une el principio de una entrada con el final de otra.

## Estado

**splicefuzz 0.2.0 es un fuzzer ciego cuyas campañas se pueden repetir con exactitud.** Todavía no lo guía nada: no mira a qué código llega cada entrada, así que solo encuentra los errores con los que tropiezan los cambios al azar de las semillas. La cobertura es la próxima versión. Lo que funciona hoy:

- `splicefuzz fuzz` ejecuta un programa con cambios al azar de unas semillas y guarda las entradas que lo hacen fallar o colgarse. Con la misma semilla de azar y el mismo número de ejecuciones guarda las mismas entradas, byte a byte, si el programa solo depende de su entrada y nada agota el tiempo ([`docs/reproducibility.md`](docs/reproducibility.md), en inglés).
- `splicefuzz lineage` reconstruye una entrada guardada a partir de la semilla de la que viene, y muestra cada operación.
- `splicefuzz repro` ejecuta un programa una vez con una entrada, dice cómo terminó (código de salida, señal o tiempo agotado) y lee el informe de AddressSanitizer que haya dejado.
- `splicefuzz doctor` dice qué ofrece la máquina: kernel, namespaces, Landlock, volcados de memoria, clang y sus sanitizers.
- El parser de informes de AddressSanitizer es una biblioteca aparte, [`splicefuzz-triage`](crates/splicefuzz-triage), que trata el informe como texto hostil.

**El target todavía no se encierra.** Puede hacer todo lo que puedas hacer tú: ejecuta solo programas de confianza, o hazlo en una máquina desechable.

### Pruébalo

Solo hace falta Docker. El target es [`planted-overflow.c`](testing/programs/planted-overflow.c), que tiene un error a propósito: copia una línea de cualquier longitud en un bloque de 16 bytes. La única semilla es la palabra `hello`.

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh cargo build --release --package splicefuzz-cli
./dev.sh clang -O1 -g -fsanitize=address testing/programs/planted-overflow.c -o target/planted-overflow
./dev.sh sh -c 'mkdir -p target/seeds && echo hello > target/seeds/a'
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/first --seed 7 --budget 3000x --deterministic -- target/planted-overflow @@
```

```text
started    --seed 7, 1 seed in the queue
progress   1000 executions in 4.8 s (206 per second), 8 findings saved, 307 more not saved
progress   2000 executions in 9.1 s (217 per second), 8 findings saved, 622 more not saved
progress   3000 executions in 14.0 s (212 per second), 8 findings saved, 946 more not saved
seed       7
ended      the budget is spent
ran        3000 executions in 14.0 s (212 per second)
findings   8 findings saved, 946 more not saved
  SIGABRT (signal 6): 8 saved, 0 repeated, 946 over the limit
repeat     --seed 7 --budget 3000x
seeds      1 used, 0 skipped
target     /work/target/planted-overflow
output     target/first
```

Bastan pocas ejecuciones porque el error está cerca de la semilla: lo provoca cualquier línea de más de 16 bytes. Las 8 entradas son distintas y el error es el mismo. Una campaña con hallazgos termina con el código de salida 1.

`repro` vuelve a ejecutar una de ellas, con los nombres en el informe. Su salida sigue con el resto de la pila y el informe completo:

```sh
./dev.sh target/release/splicefuzz repro --no-core target/first/crashes/id:000005,sig:06 -- target/planted-overflow @@
```

```text
verdict    crashed with SIGABRT (signal 6)
elapsed    22.5 ms
input      target/first/crashes/id:000005,sig:06 (57 bytes)
target     /work/target/planted-overflow
report     AddressSanitizer: heap-buffer-overflow
access     write of 1 byte at 0x7bc40e7e0020
stack
  #0   main /work/testing/programs/planted-overflow.c:27:24
...
```

`lineage` la reconstruye a partir de la semilla:

```sh
./dev.sh target/release/splicefuzz lineage target/first/crashes/id:000005,sig:06
```

```text
seed       queue/id:000000
input      crashes/id:000005,sig:06, after 8 operations
  set u32le 0 2147483647
  set u32le 2 2147483648
  delete 3 1
  add u32le 1 -16
  xor-byte 0 cd
  overwrite-copy 1 3 2
  insert-run 2 52 6c
  xor-byte 53 a5
rebuilt    57 bytes, equal to the stored file
```

La misma campaña en otro directorio deja los mismos archivos. De la comparación solo quedan fuera el registro, que tiene tiempos, y lo que escribió el target, que tiene direcciones de memoria. Primero sale el resumen, y después `diff` no encuentra diferencias:

```sh
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/second --seed 7 --budget 3000x --deterministic --quiet -- target/planted-overflow @@
./dev.sh diff -r -x events.jsonl -x diagnostics target/first target/second && echo equal
```

```text
...
equal
```

El directorio de salida de una campaña no puede existir, salvo que esté vacío: para repetir la prueba, borra `target/first` y `target/second` con `./dev.sh rm -r`. Los valores que se dan al target con `--env` quedan escritos en `splicefuzz/parameters`, dentro de ese directorio, así que míralo antes de compartir uno.

En [`docs/cli.md`](docs/cli.md) (en inglés) están todas las opciones y los códigos de salida, con un ejemplo de cada salida.

### Versiones

Las decisiones de las que parte el proyecto están en [`docs/adr`](docs/adr/README.md); las amenazas que tiene que resistir, en [`docs/threat-model.md`](docs/threat-model.md); y el código que existe, en [`docs/architecture.md`](docs/architecture.md) (los tres en inglés). Todo lo que va más allá de la 0.2.0 es diseño y plan, y se describe a continuación.

| Versión | Qué añade |
| --- | --- |
| v0.1.0 | `repro`, que ejecuta un target una vez y da un veredicto tipado; un parser de informes de AddressSanitizer; un primer `doctor`; y el pipeline de release: build reproducible, lista de materiales y procedencia firmada |
| v0.2.0 | `fuzz`, un fuzzer ciego cuyas campañas se repiten a partir de su semilla de azar, con generador propio y mutaciones guardadas como datos; un directorio de salida en el que una muerte repentina no deja entradas a medio escribir; y `lineage`, que reconstruye cada entrada guardada a partir de su semilla |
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
archive=splicefuzz-0.2.0-x86_64-unknown-linux-musl.tar.gz
gh release download v0.2.0 --repo santyxswc/splicefuzz --pattern "$archive" --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$archive" --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml
tar -xzf "$archive"
```

`gh attestation verify` falla si el archivo no lo construyó el workflow de release de este repositorio. Junto al binario, `licenses/` trae las licencias de los crates de terceros con los que se construye. En [`docs/supply-chain.md`](docs/supply-chain.md) (en inglés) se explica cómo verificar sin conexión, cómo comprobar la lista de materiales, cómo construir tú mismo el mismo archivo y qué no cubren estas comprobaciones.

## Cómo está diseñado

Este es el diseño de la 1.0. De lo que describe este párrafo, la 0.2.0 tiene el motor sin cobertura, y arranca un proceso por cada entrada. `splicefuzz cc` compila el target con el clang de serie y le enlaza un runtime pequeño en C, que numera las aristas del programa y las cuenta en memoria compartida. El motor elige una entrada del corpus, la muta y ejecuta el target con un forkserver o en un bucle persistente. Si la ejecución tocó una arista, o un rango de cuentas, que no se había visto, la entrada pasa al corpus. Los fallos se confirman en un proceso limpio, se agrupan por su firma y se reducen a una entrada pequeña que sigue provocando el mismo error.

- **El target se trata como hostil.** Lo que escribe se lee con límites y se escapa antes de mostrarlo. En la 1.0, el proceso que lo lee no tendrá permisos para lanzar el target, el que lo lanza no leerá nada de él, y el motor nunca juzgará memoria que el target todavía pueda cambiar ([ADR 0009](docs/adr/0009-target-is-hostile.md)). Hoy un solo proceso hace las dos cosas.
- **El motor no puede mirar el reloj.** Se construye sin la biblioteca estándar y recibe de fuera la hora y la semilla de azar. Por eso se puede repetir una campaña ([ADR 0007](docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md)).
- **`unsafe` vive en un solo crate**, y [cada bloque está registrado](docs/unsafe.md) con la razón por la que es correcto.
- **Cada arista tendrá su propio byte.** El mapa medirá lo que el programa necesite, para que no haya colisiones y un programa pequeño no pague por un mapa grande ([ADR 0005](docs/adr/0005-numbered-guards-and-exact-map.md)).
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
