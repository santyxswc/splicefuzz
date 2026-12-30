# splicefuzz

[English](README.md) | **Español**

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18888/badge)](https://www.bestpractices.dev/es/projects/18888)

Un fuzzer de caja gris guiado por cobertura para programas en C y C++ en Linux, con el motor escrito desde cero en Rust. Ejecuta un programa con muchas entradas mutadas, conserva las que llegan a código nuevo y guarda las que lo hacen fallar o colgarse. Trata ese programa como hostil, y sus campañas se pueden repetir a partir de su semilla de azar.

El nombre viene de *splicing*, la mutación que une el principio de una entrada con el final de otra. splicefuzz la tiene desde la 0.5.0.

## Estado

**splicefuzz 0.8.0 se guía por la cobertura y, si se le pide, por aquello con lo que el target compara su entrada. Mantiene vivo el target de una entrada a la siguiente, elige qué entradas merecen más cambios, dice cuáles de los fallos que encontró son probablemente el mismo error y ejecuta el target en un sandbox.** Lo que funciona hoy:

- `splicefuzz cc` y `splicefuzz c++` compilan un programa, o un harness de libFuzzer, con el clang de serie para que informe de a cuáles de sus aristas llega una entrada. AddressSanitizer y UndefinedBehaviorSanitizer son opciones.
- `splicefuzz fuzz` ejecuta ese programa con cambios al azar de unas semillas, sigue a partir de las entradas que llegan a algo nuevo y guarda las que lo hacen fallar o colgarse. Recorre su cola por ciclos y cambia más veces las entradas más prometedoras. Con `--trim`, además, acorta cada una de las nuevas. Con `--deterministic`, con la misma semilla de azar y el mismo número de ejecuciones guarda las mismas entradas, byte a byte, si el programa solo depende de su entrada y nada agota el tiempo ([`docs/reproducibility.md`](docs/reproducibility.md), en inglés). Con `--blind` acepta cualquier programa y no mira la cobertura.
- Una campaña a la que mataron sigue con `fuzz --resume` desde el último punto de control que escribió. Con `--deterministic` deja los mismos archivos que una que nunca se cortó, por muchas veces que ocurra, si el programa no guarda nada de una entrada a la siguiente ([`docs/cli.md`](docs/cli.md#going-on-with-a-campaign), en inglés).
- Con `splicefuzz cc --cmp`, el target puede decir además qué compara: números, los casos de un `switch` y lo que pasa a `memcmp`, `strcmp` y otras cuatro funciones. `fuzz --cmp` busca en la entrada un lado de cada comparación y escribe ahí el otro, y `fuzz --auto-dictionary` aprende las palabras del programa. Con ellas, una campaña pasa un número o una palabra que se compara de una sola vez, sin diccionario. Ninguna de las dos está activada por defecto, porque cada una fue un poco peor en una biblioteca de [la ablación](docs/ablation.md#comparisons) (en inglés). `showmap --cmp` lista las comparaciones de una entrada.
- El target se ejecuta de una de tres maneras. Un programa con su propio `main` arranca una vez y hace una copia de sí mismo por cada entrada (un *forkserver*). Un harness de libFuzzer procesa muchas entradas en un solo proceso (modo *persistente*). Con `--executor forkexec`, cada entrada tiene un proceso nuevo.
- Lo que un target que sigue vivo dice de sí mismo no basta para dar algo por hallazgo: cada fallo y cada tiempo agotado se repite en un proceso nuevo, que tiene la última palabra. Un fallo que ahí no se repite se guarda aparte, con las entradas que lo precedieron.
- `splicefuzz showmap` lista las aristas a las que llega una entrada, con función, archivo y línea.
- `fuzz` acepta además diccionarios (`-x`), y une el principio de una entrada con el final de otra cuando su cola ya no da nada nuevo. Cada mecanismo tiene su opción, y en [`docs/ablation.md`](docs/ablation.md) (en inglés) está lo que vale cada uno, también cuando no vale nada que se haya podido medir.
- `splicefuzz cmin` copia a un directorio nuevo unos pocos archivos de un corpus que juntos llegan exactamente a lo mismo que todos.
- `splicefuzz lineage` reconstruye una entrada guardada a partir de la semilla de la que viene, y muestra cada operación.
- `splicefuzz repro` ejecuta un programa una vez con una entrada, dice cómo terminó (código de salida, señal, tiempo agotado o un límite) y lee el informe de AddressSanitizer o de UndefinedBehaviorSanitizer que haya dejado.
- `splicefuzz triage` ejecuta otra vez los fallos y los cuelgues de una campaña y junta en un grupo los que probablemente son el mismo error. Escribe un informe en Markdown, JSON y SARIF y, por cada grupo, un directorio con una entrada y la orden que la vuelve a ejecutar. Un grupo es una conjetura, y [`docs/triage.md`](docs/triage.md#what-this-does-not-tell) (en inglés) dice dónde falla.
- `splicefuzz tmin` hace más pequeña una entrada mientras muestre el mismo error, o mientras llegue a las mismas aristas.
- `splicefuzz doctor` dice qué ofrece la máquina, y qué hacer con lo que falta: kernel, namespaces, Landlock, volcados de memoria, clang y sus sanitizers.
- El parser de los informes de los sanitizers y las reglas de los grupos son una biblioteca aparte, [`splicefuzz-triage`](crates/splicefuzz-triage), que trata cada informe como texto hostil.

Lo que todavía no hace: `fuzz` no agrupa ni minimiza los fallos por sí mismo; eso lo hacen después `triage` y `tmin`. Y solo pasa una comparación si el programa compara los bytes de la entrada tal como están. Lo siguen deteniendo un valor que se transforma antes, como un número en decimal, y un cambio que exige otra suma de comprobación ([`docs/roadblocks.md`](docs/roadblocks.md#what-comparisons-do-not-buy), en inglés).

**El target se ejecuta en un [sandbox](docs/cli.md#sandbox) (en inglés), y splicefuzz también renuncia a sus propios permisos**, hasta donde el sistema lo permite:

- **Lo que obtienes.** El target solo escribe en sus propios directorios temporales y en lo que indique `--sandbox-write`. No encuentra tu directorio personal, no tiene red, no ve ningún otro proceso, y nada de lo que arranca le sobrevive. Tiene límites para su memoria, para sus procesos y para el tamaño de cada archivo. El proceso que lee lo que escribe solo puede escribir en su salida y no puede ejecutar nada.
- **Lo que sigue abierto.** Donde los namespaces están denegados, como en la mayoría de los contenedores, Landlock le sigue negando esas escrituras y tu directorio personal, y menos de lo demás. El target puede leer lo que está fuera de tu directorio personal y no se ha ocultado. La memoria residente no tiene límite. Un error del kernel atraviesa todo esto. Sin Landlock ni namespaces no hay sandbox.

La salida dice qué hubo, `--sandbox require` se niega a ejecutar el target si falta algo, y `splicefuzz doctor` dice qué falta y qué se puede hacer. [La lista de lo que sigue abierto](docs/threat-model.md#what-the-sandbox-leaves-open) (en inglés) está completa hasta donde sabemos, y al lado está la prueba de cada promesa. **Ejecuta lo que no sea de confianza en una máquina desechable.**

### Requisitos

- Linux 5.11 o posterior en x86-64.
- clang 14 o posterior, para `splicefuzz cc`. La CI ejecuta todas las pruebas con clang 23, y con clang 14 compila un target y le hace fuzzing. Las versiones intermedias no se prueban.
- `llvm-symbolizer`, opcional: sin él, `showmap` y los informes tienen direcciones en lugar de nombres.

### Pruébalo

Aquí solo hace falta Docker, porque el contenedor de desarrollo trae lo demás. El target es [`magic-bytes.c`](targets/roadblocks/magic-bytes.c), que tiene un error a propósito detrás de un obstáculo: la entrada tiene que empezar por la palabra `BOOM`, que se compara byte a byte. La única semilla es `AAAAAAAA`.

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh cargo build --release --package splicefuzz-cli
./dev.sh target/release/splicefuzz cc -- -O2 -o target/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh sh -c 'mkdir -p target/seeds && printf AAAAAAAA > target/seeds/a'
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/guided --seed 9 --max-len 48 --budget 10000x --deterministic -- target/magic-bytes
```

```text
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/guided, reads only /work/target/guided, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
started    --seed 9, 1 seed in the queue, 9 positions in the map, forkserver executor
progress   1000 executions in 0.2 s (4115 per second), no findings, 2 entries, 3 of 9 positions seen, 100.0% stable, cycle 3 with 2 favored
...
progress   10000 executions in 2.3 s (4210 per second), 1 finding saved, 0 more not saved, 4 entries, 5 of 9 positions seen, 100.0% stable, cycle 14 with 4 favored
seed       9
ended      the budget is spent
ran        10000 executions in 2.4 s (4140 per second)
findings   1 finding saved, 0 more not saved
  SIGSEGV (signal 11): 1 saved, 0 repeated, 0 over the limit, 0 with nothing new
guards     8 in the target
coverage   4 entries, 5 of 9 positions seen, 100.0% stable
queue      explore, in cycle 14, 4 favored
compared   nothing: the target was built without --cmp
executor   forkserver, with a deadline of 1000 ms, and 1 input run again in a new process
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/guided, reads only /work/target/guided, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 9 --budget 10000x --deterministic --schedule explore --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/magic-bytes
output     target/guided
```

La salida está cortada donde están los puntos. `fuzz` eligió el forkserver, porque el target tiene su propio `main`. Cada byte acertado de la palabra llega a una arista a la que no había llegado ninguna entrada, así que esa entrada se conserva y el byte siguiente se busca a partir de ella. El fallo llegó en la ejecución 5286, y un proceso nuevo lo repitió. Con las semillas de azar del 1 al 10 hacen falta entre 5286 y 180 923 ejecuciones, como cuenta [`docs/roadblocks.md`](docs/roadblocks.md) (en inglés). Una campaña con hallazgos termina con el código de salida 1.

`lineage` reconstruye la entrada a partir de la semilla. Muestra las entradas del camino, cada una con sus operaciones, que aquí están cortadas:

```sh
./dev.sh target/release/splicefuzz lineage target/guided/crashes/id:000000,sig:11
```

```text
seed       queue/id:000000
input      queue/id:000001, after 64 operations
  insert-copy 0 0 8
  insert-run 3 23 cd
...
input      queue/id:000002, after 10 operations
  delete 7 13
  insert-bytes 7 (1 byte) A
...
input      queue/id:000003, after 16 operations
  insert-run 1 31 4f
  delete 8 25
...
input      crashes/id:000000,sig:11, after 8 operations
  set u16le 10 2049
  add u16be 25 -31
...
rebuilt    42 bytes, equal to the stored file
```

`repro` la ejecuta otra vez. Este target no tiene sanitizer, así que solo queda la señal:

```sh
./dev.sh target/release/splicefuzz repro --no-core target/guided/crashes/id:000000,sig:11 -- target/magic-bytes
```

```text
verdict    crashed with SIGSEGV (signal 11)
elapsed    1.9 ms
input      target/guided/crashes/id:000000,sig:11 (42 bytes)
target     /work/target/magic-bytes
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     no AddressSanitizer or UndefinedBehaviorSanitizer report
standard error: empty
```

`showmap` dice hasta dónde llegó: hasta la función `copy`, donde está el error. La línea 65 es la que sigue al último byte de la palabra. Clang omite las aristas que otras ya implican, así que los bytes anteriores no tienen línea propia:

```sh
./dev.sh target/release/splicefuzz showmap --no-core target/guided/crashes/id:000000,sig:11 -- target/magic-bytes
```

```text
verdict    crashed with SIGSEGV (signal 11)
input      target/guided/crashes/id:000000,sig:11 (42 bytes)
target     /work/target/magic-bytes
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine is not confined: this command starts a symbolizer on files that the target names
reached    3 of 8 edges
position  count  place
       1      1  /work/target/magic-bytes+0x1250 main /work/targets/roadblocks/magic-bytes.c:44
       7      1  /work/target/magic-bytes+0x12bf main /work/targets/roadblocks/magic-bytes.c:65:13
       8      1  /work/target/magic-bytes+0x1340 copy /work/targets/roadblocks/magic-bytes.c:38
```

**La misma campaña sin cobertura no encuentra nada** en el mismo número de ejecuciones. Además arranca un proceso nuevo por cada entrada, que es más lento. Termina con el código de salida 0:

```sh
./dev.sh target/release/splicefuzz fuzz --blind -i target/seeds -o target/blind --seed 9 --max-len 48 --budget 10000x --deterministic --quiet -- target/magic-bytes
```

```text
seed       9
ended      the budget is spent
ran        10000 executions in 15.5 s (643 per second)
findings   no findings
executor   forkexec, with a deadline of 1000 ms
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/blind, reads only /work/target/blind, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
repeat     --seed 9 --budget 10000x --deterministic --executor forkexec
seeds      1 used, 0 skipped
target     /work/target/magic-bytes
output     target/blind
```

En [`docs/roadblocks.md`](docs/roadblocks.md) hay cincuenta campañas de cada tipo sobre este programa, con un presupuesto mayor: todas las que usan cobertura encuentran el error, y ninguna de las ciegas lo hace.

Una campaña que se repite en otro directorio deja los mismos archivos. De la comparación solo quedan fuera el registro y el punto de control, que tienen tiempos, y lo que escribió el target, que puede tener direcciones de memoria. Primero sale el resumen, y después `diff` no encuentra diferencias:

```sh
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/again --seed 9 --max-len 48 --budget 10000x --deterministic --quiet -- target/magic-bytes
./dev.sh diff -r -x events.jsonl -x diagnostics -x checkpoint target/guided target/again && echo equal
```

```text
...
equal
```

**Una palabra que se compara de una sola vez necesita un diccionario, o las comparaciones.** En [`whole-word.c`](targets/roadblocks/whole-word.c) el obstáculo es una palabra de ocho bytes, y acertar siete no lleva a nada nuevo. La cobertura sola no lo pasa. Con un archivo de ocho palabras, una de ellas la correcta, el fallo llega en la ejecución 252:

```sh
./dev.sh target/release/splicefuzz cc -- -O2 -o target/whole-word targets/roadblocks/whole-word.c
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/dictionary -x targets/roadblocks/whole-word.dict --seed 1 --max-len 48 --budget 5000x --deterministic --quiet -- target/whole-word
```

```text
seed       1
ended      the budget is spent
ran        5000 executions in 1.2 s (4095 per second)
findings   1 finding saved, 24 more not saved
  SIGSEGV (signal 11): 1 saved, 0 repeated, 0 over the limit, 24 with nothing new
guards     5 in the target
coverage   1 entry, 2 of 6 positions seen, 100.0% stable
queue      explore, in cycle 39, 1 favored
dictionary 8 words
compared   nothing: the target was built without --cmp
executor   forkserver, with a deadline of 1000 ms, and 25 inputs run again in a new process
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/dictionary, reads only /work/target/dictionary, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 5000x --deterministic --schedule explore -x targets/roadblocks/whole-word.dict --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/whole-word
output     target/dictionary
```

**Con `--cmp`, el target dice qué compara y la campaña lo aprovecha.** En [`magic-64.c`](targets/roadblocks/magic-64.c) el obstáculo es un número de 64 bits que se compara de una sola vez, y nadie le da un diccionario a `fuzz`. El programa compara los ocho primeros bytes de la semilla con el número, `fuzz` escribe ahí el número, y el fallo llega en la ejecución 8:

```sh
./dev.sh target/release/splicefuzz cc --cmp -- -O2 -o target/magic-64 targets/roadblocks/magic-64.c
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/compared --seed 1 --max-len 48 --budget 5000x --deterministic --quiet --cmp --auto-dictionary -- target/magic-64
./dev.sh target/release/splicefuzz lineage target/compared/crashes/id:000000,sig:11
```

```text
seed       1
ended      the budget is spent
ran        5000 executions in 1.4 s (3360 per second)
findings   1 finding saved, 138 more not saved
  SIGSEGV (signal 11): 1 saved, 0 repeated, 0 over the limit, 138 with nothing new
guards     5 in the target
coverage   1 entry, 2 of 6 positions seen, 100.0% stable
queue      explore, in cycle 38, 1 favored
compared   1 entry: 2 inputs from comparisons, 2 words learned
executor   forkserver, with a deadline of 1000 ms, and 139 inputs run again in a new process
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/compared, reads only /work/target/compared, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 5000x --deterministic --schedule explore --cmp --auto-dictionary --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/magic-64
output     target/compared
seed       queue/id:000000
input      crashes/id:000000,sig:11, after 1 operation
  overwrite-bytes 0 (8 bytes) \x89\xab\x12\xcd4\xefVx
rebuilt    8 bytes, equal to the stored file
```

El fallo es la semilla con un solo cambio. El número también queda aprendido como palabra, en los dos órdenes de bytes, y está en `target/compared/splicefuzz/auto-dictionary`. **La misma campaña sin las dos opciones no encuentra nada:**

```sh
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/not-compared --seed 1 --max-len 48 --budget 5000x --deterministic --quiet -- target/magic-64
```

```text
seed       1
ended      the budget is spent
ran        5000 executions in 1.1 s (4545 per second)
findings   no findings
guards     5 in the target
coverage   1 entry, 2 of 6 positions seen, 100.0% stable
queue      explore, in cycle 39, 1 favored
compared   nothing: neither --cmp nor --auto-dictionary was given
executor   forkserver, with a deadline of 1000 ms
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/not-compared, reads only /work/target/not-compared, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 5000x --deterministic --schedule explore --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/magic-64
output     target/not-compared
```

Esto funciona cuando el programa compara los bytes de la entrada tal como están. En [`docs/roadblocks.md`](docs/roadblocks.md#what-comparisons-buy) (en inglés) hay seis programas más que así se resuelven y que la cobertura sola no pasa, y [dos que no resuelve](docs/roadblocks.md#what-comparisons-do-not-buy).

**Un harness de libFuzzer se ejecuta en un solo proceso.** [`echo-records.c`](targets/harnesses/echo-records.c) contesta a registros que dicen cuánto miden, y se cree la longitud antes de comprobarla. Eso lee memoria más allá de la entrada, y sin AddressSanitizer nadie se entera. `-fsanitize=fuzzer` le pone un `main`, igual que con clang, y `fuzz` elige por sí solo el modo persistente:

```sh
./dev.sh target/release/splicefuzz cc --asan -- -fsanitize=fuzzer -O1 -g -o target/echo-records targets/harnesses/echo-records.c
./dev.sh sh -c 'mkdir -p target/records && printf "n\005hello" > target/records/a'
./dev.sh target/release/splicefuzz fuzz -i target/records -o target/persistent --seed 1 --budget 20000x --deterministic --quiet -- target/echo-records
```

```text
seed       1
ended      the budget is spent
ran        20000 executions in 24.5 s (815 per second)
findings   8 findings saved, 1688 more not saved
  SIGABRT (signal 6): 8 saved, 0 repeated, 12 over the limit, 1676 with nothing new
guards     8 in the target
coverage   27 entries, 8 of 9 positions seen, 100.0% stable
queue      explore, in cycle 4, 4 favored
compared   nothing: the target was built without --cmp
executor   persistent, with a deadline of 1000 ms, and 1696 inputs run again in a new process
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/persistent, reads only /work/target/persistent, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 20000x --deterministic --schedule explore --executor persistent --iterations 1000
seeds      1 used, 0 skipped
target     /work/target/echo-records
output     target/persistent
```

De las 20 000 entradas fallaron 1696. Cada una costó un proceso nuevo que la repitió y otro más para seguir, y por eso esto queda lejos de las [70 000 a 85 000 por segundo](docs/performance.md) (en inglés) de un harness que nunca falla. `repro` muestra el error en la segunda, cuyo registro dice medir 101 bytes y tiene menos. El resto del informe está cortado:

```sh
./dev.sh target/release/splicefuzz repro --no-core target/persistent/crashes/id:000001,sig:06 -- target/echo-records
```

```text
verdict    crashed with SIGABRT (signal 6)
elapsed    36.4 ms
input      target/persistent/crashes/id:000001,sig:06 (27 bytes)
target     /work/target/echo-records
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     AddressSanitizer: heap-buffer-overflow
access     read of 101 bytes at 0x7c0b083e005b
stack
  #0   __asan_memcpy /work/target/echo-records+0xdbb9f
  #1   answer /work/targets/harnesses/echo-records.c:31:5
  #2   LLVMFuzzerTestOneInput /work/targets/harnesses/echo-records.c:44:13
...
```

**`triage` dice cuántos errores son**, hasta donde se puede saber. Aquí los 8 fallos guardados son uno solo:

```sh
./dev.sh target/release/splicefuzz triage target/persistent --no-core --source-root /work --report target/triage -- target/echo-records
```

```text
found      8 findings in 1 group
  d0da7d2c5722990f invalid-read: heap-buffer-overflow read in answer at /work/targets/harnesses/echo-records.c:31:5 (8 inputs, such as crashes/id:000004,sig:06)
signature  3-functions
names      from /usr/lib/llvm-23/bin/llvm-symbolizer
campaign   target/persistent
target     /work/target/echo-records
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/triage, reads only /work/target/persistent, /work/target/triage, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     target/triage
```

En `target/triage` queda el informe en sus tres formas y, en `groups/d0da7d2c5722990f/`, la más pequeña de esas entradas con la orden que la vuelve a ejecutar.

**`tmin` hace más pequeña una de ellas.** El resultado es `e0`: un registro que dice tener 48 bytes y no tiene ninguno.

```sh
./dev.sh target/release/splicefuzz tmin target/persistent/crashes/id:000001,sig:06 -o target/small -- target/echo-records
```

```text
size       2 of 27 bytes
kept       signature d0da7d2c5722990f (3-functions): heap-buffer-overflow read in answer
verdict    crashed with SIGABRT (signal 6)
ran        3 executions of the input and 16 smaller or simpler ones: 6 did the same, and 0 failed in another way
stopped    at a fixed point
input      target/persistent/crashes/id:000001,sig:06
target     /work/target/echo-records
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/small, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
output     target/small
```

**`cmin` reduce la cola** a los archivos que hacen falta para llegar a lo mismo que todos juntos:

```sh
./dev.sh target/release/splicefuzz cmin -i target/persistent/queue -o target/reduced -- target/echo-records
```

```text
kept       16 of 27 files (15148 of 19456 bytes)
reached    8 positions with 35 buckets, the same as the whole corpus
findings   0 files: 0 crashed and 0 timed out
ran        54 executions
target     /work/target/echo-records
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/reduced, reads only /work/target/reduced, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
output     target/reduced
```

El directorio de salida de una campaña nueva no puede existir, salvo que esté vacío: para repetir la prueba, borra `target/guided`, `target/blind`, `target/again`, `target/dictionary`, `target/compared`, `target/not-compared`, `target/persistent`, `target/triage`, `target/small` y `target/reduced` con `./dev.sh rm -r`. Los valores que se dan al target con `--env` quedan escritos en `splicefuzz/parameters`, dentro de ese directorio, así que míralo antes de compartir uno.

En [`docs/cli.md`](docs/cli.md) (en inglés) están todas las opciones y los códigos de salida, con un ejemplo de cada salida.

### Velocidad

En dos targets pequeños y con un solo procesador, el forkserver de splicefuzz alcanza el 89 % de las ejecuciones por segundo del de AFL++. En modo persistente alcanza el 60 % en un target y el 54 % en el otro; la 0.4.0 se quedaba en el 59 % y el 38 %. En [`docs/performance.md`](docs/performance.md) (en inglés) están la tabla, cómo se midió y lo que esos números no dicen.

### Versiones

Las decisiones de las que parte el proyecto están en [`docs/adr`](docs/adr/README.md); las amenazas que tiene que resistir, en [`docs/threat-model.md`](docs/threat-model.md); y el código que existe, en [`docs/architecture.md`](docs/architecture.md) (los tres en inglés). Todo lo que va más allá de la 0.8.0 es diseño y plan, y se describe a continuación.

| Versión | Qué añade |
| --- | --- |
| v0.1.0 | `repro`, que ejecuta un target una vez y da un veredicto tipado; un parser de informes de AddressSanitizer; un primer `doctor`; y el pipeline de release: build reproducible, lista de materiales y procedencia firmada |
| v0.2.0 | `fuzz`, un fuzzer ciego cuyas campañas se repiten a partir de su semilla de azar, con generador propio y mutaciones guardadas como datos; un directorio de salida en el que una muerte repentina no deja entradas a medio escribir; y `lineage`, que reconstruye cada entrada guardada a partir de su semilla |
| v0.3.0 | Guiado por cobertura, con `fork` y `exec` por cada entrada: `splicefuzz cc`, que enlaza un runtime en C dentro del target; un formato especificado para la memoria que comparten los dos lados; `showmap`, con archivo y línea; y el primer obstáculo, con sus mediciones |
| v0.4.0 | El forkserver y el modo persistente, con mensajes añadidos al protocolo y targets hostiles para ellos; un `main` para los harnesses de libFuzzer; hallazgos que confirma un proceso nuevo; y las primeras [mediciones](docs/performance.md) al lado de AFL++ |
| v0.5.0 | Una cola por ciclos con entradas favoritas y dos planes de energía, splicing, diccionarios, y recorte y recorridos opcionales; `cmin`, que reduce un corpus; dos obstáculos más; y la [ablación](docs/ablation.md), que mide cada mecanismo frente a sí mismo apagado |
| v0.6.0 | Comparaciones: un target compilado con `cc --cmp` dice qué compara, `fuzz --cmp` lo escribe en la entrada y `fuzz --auto-dictionary` aprende palabras de ahí; `showmap --cmp`; y ocho obstáculos más, dos de los cuales no resuelve nada de lo que hay aquí |
| v0.7.0 | Triage: `triage` junta los fallos de una campaña en grupos según una firma, con una clase y el CWE, y escribe informes en Markdown, JSON y SARIF; `tmin` hace más pequeña una entrada mientras muestre el mismo error; se leen los informes de UndefinedBehaviorSanitizer; y los grupos se midieron con errores conocidos, junto a CASR |
| v0.8.0 | Encierro: el target en sus propios namespaces y bajo Landlock, el motor sin los permisos que no necesita, y límites para la memoria, los archivos y los procesos; `fuzz --resume`, para las campañas que alguien mata; y una batería de pruebas de caos que las mata |
| v0.9.0 | La evaluación frente a AFL++ y libFuzzer, con sus datos crudos, y la tabla de lo que detiene al fuzzer |
| v1.0.0 | Un modo para CI con una acción de GitHub y una campaña sobre proyectos reales |

## Instalar y verificar

Cada [versión publicada](https://github.com/santyxswc/splicefuzz/releases) trae un binario estático para Linux en x86-64. No hay que instalarlo ni necesita bibliotecas, pero `splicefuzz cc` necesita [clang](#requisitos). Con la [CLI de GitHub](https://cli.github.com) y la sesión iniciada:

```sh
archive=splicefuzz-0.8.0-x86_64-unknown-linux-musl.tar.gz
gh release download v0.8.0 --repo santyxswc/splicefuzz --pattern "$archive" --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$archive" --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml
tar -xzf "$archive"
```

`gh attestation verify` falla si el archivo no lo construyó el workflow de release de este repositorio. Junto al binario, `licenses/` trae las licencias de los crates de terceros con los que se construye. En [`docs/supply-chain.md`](docs/supply-chain.md) (en inglés) se explica cómo verificar sin conexión, cómo comprobar la lista de materiales, cómo construir tú mismo el mismo archivo y qué no cubren estas comprobaciones.

El archivo trae también `splicefuzz-cc` y `splicefuzz-c++`, dos enlaces a `splicefuzz`. Con esos nombres acepta los argumentos de un compilador, que es lo que espera un sistema de compilación. Con el directorio descomprimido en `PATH`:

```sh
CC=splicefuzz-cc CXX=splicefuzz-c++ ./configure
```

También sirve una ruta absoluta.

Los crates están en [crates.io](https://crates.io/crates/splicefuzz-cli) desde la versión 0.5.0, y `cargo install --locked splicefuzz-cli` compila el programa a partir de ellos. No tienen procedencia firmada, que el archivo de la release sí tiene ([`docs/supply-chain.md`](docs/supply-chain.md#what-is-not-covered), en inglés). `cargo install` solo instala `splicefuzz`; en [`docs/cli.md`](docs/cli.md#in-a-build-system) (en inglés) se explica cómo crear los dos nombres.

## Cómo está diseñado

Este es el diseño de la 1.0. La 0.8.0 tiene todo lo que describe este párrafo: una campaña confirma sus fallos en un proceso nuevo, y `triage` y `tmin` los agrupan y los reducen después. `splicefuzz cc` compila el target con el clang de serie y le enlaza un runtime pequeño en C, que numera las aristas del programa y las cuenta en memoria compartida. El motor elige una entrada del corpus, la muta y ejecuta el target con un forkserver o en un bucle persistente. Si la ejecución tocó una arista, o un rango de cuentas, que no se había visto, la entrada pasa al corpus. Si el target se compiló para decir qué compara, eso también se puede escribir en la entrada. Los fallos se confirman en un proceso nuevo, se agrupan por su firma y se reducen a una entrada pequeña que sigue provocando el mismo error.

- **El target se trata como hostil.** Lo que escribe se lee con límites y se escapa antes de mostrarlo. El proceso que lo lee no tiene permisos para lanzar el target, y el que lo lanza no lee nada de él ([ADR 0017](docs/adr/0017-confined-engine-and-auxiliary-process.md)). El motor nunca juzga memoria que el target todavía pueda cambiar: juzga una copia.
- **El motor no puede mirar el reloj.** Se construye sin la biblioteca estándar y recibe de fuera la hora y la semilla de azar. Por eso se puede repetir una campaña ([ADR 0007](docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md)).
- **`unsafe` vive en un solo crate**, y [cada bloque está registrado](docs/unsafe.md) con la razón por la que es correcto.
- **Las pruebas también se prueban.** En el código que decide qué es nuevo, qué va después y qué fallos son el mismo, se cambian las líneas una a una para ver si alguna prueba lo nota. En [`docs/mutation-testing.md`](docs/mutation-testing.md) (en inglés) están los resultados, y lo que no dicen.
- **Cada arista tiene su propio byte.** El mapa mide lo que el programa necesita, para que no haya colisiones y un programa pequeño no pague por un mapa grande ([ADR 0005](docs/adr/0005-numbered-guards-and-exact-map.md)).
- **Linux primero, con las costuras para otros sistemas abiertas** ([ADR 0010](docs/adr/0010-one-platform-now-seams-for-the-others.md)).

## En qué se diferencia de otros fuzzers

No pretende ganarles. Para buscar errores en producción hoy, usa uno de estos:

- **[AFL++](https://github.com/AFLplusplus/AFLplusplus)** es la referencia. Admite muchos más tipos de target y tiene años de uso detrás. splicefuzz aprende de su diseño, lo reconoce y no copia nada de su código ([ADR 0003](docs/adr/0003-aflpp-as-design-reference.md)).
- **[LibAFL](https://github.com/AFLplusplus/LibAFL)** es una biblioteca para construir fuzzers en Rust, y la opción correcta para quien necesite uno. splicefuzz escribe su propio motor porque el motor es justo lo que estudia ([ADR 0002](docs/adr/0002-own-engine-instead-of-libafl.md)).
- **[libFuzzer](https://llvm.org/docs/LibFuzzer.html)** viene con clang y corre dentro del proceso del target. splicefuzz acepta los mismos harnesses, compilados con `splicefuzz cc`, y deja el fuzzer en otro proceso.

Lo que este proyecto quiere aportar son mediciones: cuánto vale cada mecanismo cuando se apaga, qué obstáculos detienen al fuzzer, y a qué distancia queda de AFL++ y por qué.

Estos son objetivos para la 1.0. Se han medido el O1 y el O4, y [cómo se medirán el O2 y el O3](docs/evaluation.md) (en inglés) quedó escrito antes de la primera ejecución. El O1 se alcanza en los dos targets pequeños de la medición, en uno de ellos por poco en modo persistente ([los números](docs/performance.md#the-goal), en inglés). **En libxml2 no se alcanza**: 77 % con forkserver y 45 % en modo persistente ([los números](docs/performance.md#what---cmp-costs-a-campaign), en inglés). El O4 se alcanza en once errores plantados y nueve CVE: ningún grupo con dos errores, dos grupos como mucho para un error con mediana de uno, y ninguna entrada que cambiara de grupo en 396 minimizaciones. **Esos errores difícilmente podían mostrar dos en un mismo grupo** ([los números y sus límites](docs/triage.md#how-good-the-grouping-is), en inglés).

| Objetivo | Umbral |
| --- | --- |
| O1. Velocidad | En un núcleo, con los mismos targets y la misma máquina: al menos el 80 % de las ejecuciones por segundo de AFL++ con forkserver, y al menos el 50 % en modo persistente |
| O2. Cobertura | A las 6 horas, con 10 repeticiones sobre cinco targets de FuzzBench: una mediana de al menos el 85 % de la cobertura de AFL++ en cuatro de los cinco, medida en un binario neutral |
| O3. Errores reales | Al menos tres de cada cuatro CVE conocidos en versiones fijadas, cada uno encontrado en más de la mitad de 10 repeticiones de una hora, con el tiempo de AFL++ al lado. Todos los errores plantados, en 10 de 10 y dentro de su presupuesto |
| O4. Triage | Ningún grupo de fallos mezcla dos errores. Cada error cae en tres grupos como mucho, con mediana de uno. La minimización nunca cambia una entrada de grupo |

Si un objetivo no se cumple, se publicará el número real con su explicación. No se cambiarán los targets para que cuadre.

## Lo que la 1.0 no hará

Ni Windows, ni macOS, ni arm64. Ni binarios sin código fuente, ni targets en lenguajes distintos de C y C++. Tampoco una interfaz de terminal completa, compatibilidad con binarios compilados para AFL++ ni intercambio de entradas entre instancias. No detectará memoria sin inicializar ni fugas. La lista completa, con los motivos, está en el [ADR 0001](docs/adr/0001-scope-of-1-0.md).

El encierro del target es defensa en profundidad, no una frontera demostrada. La severidad de un fallo será una heurística, no una prueba de que se pueda explotar.

## Contribuir y seguridad

Los errores, las preguntas y las propuestas van al [gestor de incidencias](https://github.com/santyxswc/splicefuzz/issues). En [`CONTRIBUTING.md`](CONTRIBUTING.md#reporting-bugs) se explica qué incluir en un reporte y cómo se hacen los cambios. Las vulnerabilidades se reportan en privado, como indica [`SECURITY.md`](SECURITY.md). Los cambios entre versiones están en [`CHANGELOG.md`](CHANGELOG.md). Los tres documentos están en inglés.

## Uso responsable

Haz fuzzing solo de software que tengas autorización para probar, en tu propia máquina y nunca contra servicios ajenos. Lo que encuentres en software de terceros, repórtalo en privado a quienes lo mantienen antes de publicarlo. Acceder a sistemas sin permiso es delito en casi todas partes; en Colombia, la Ley 1273 de 2009.

## Licencia

[Apache-2.0](LICENSE).
