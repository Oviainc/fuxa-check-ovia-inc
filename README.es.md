# FUXA Check, un original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador FUXA SCADA/HMI, construido por OVIA a partir de la vigilancia CVE: un verificador local y sin conexión para el conjunto de vulnerabilidades de frangoteam FUXA publicado por Cisco Talos, encabezado por CVE-2026-42922 con CVSS 9.8. Los veredictos provienen únicamente de los datos que suministra el operador, y nada de lo suministrado al verificador sale de la máquina.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para todo el parque, con versiones actualizadas y triaje en todo un parque, es la capa de pago que se encuentra detrás.

## Historia

El conjunto de Talos contra la compilación FUXA 1.3.2-2809 es un fallo de autorización en lo más alto de la escala de severidad: se verifica la firma, la identidad nunca. Los parques SCADA y HMI son exactamente donde un verificador nunca debe sondear, obtener ni escanear, por lo que la herramienta se construyó solo local desde la primera línea: parámetros de línea de comandos para una instancia, o un archivo de inventario suministrado por el operador para el parque.

# FUXA SCADA/HMI Checker: el conjunto CVE-2026-42922

Un verificador local y sin conexión para el conjunto de
vulnerabilidades de frangoteam FUXA publicado por Cisco Talos
sobre la compilación 1.3.2-2809:
CVE-2026-42922 (CVSS 3.1 **9.8**) con los socios del conjunto
CVE-2026-42949 (5.6) y CVE-2026-40063 (5.3). Python 3, solo
biblioteca estándar.

**Solo local por diseño.** Las herramientas cibernéticas se ejecutan en el propio
parque del operador, y el verificador no realiza llamadas de red de ningún tipo: sin
sondeos, sin obtención, sin escaneos. Los veredictos provienen únicamente de los datos
que suministra el operador: parámetros de línea de comandos para una instancia, o un
archivo de inventario JSON/CSV suministrado por el operador. Nada de lo suministrado al
verificador sale de la máquina.

## El conjunto

### CVE-2026-42922: firma verificada, identidad nunca verificada (9.8)

- Aviso: TALOS-2026-2419; debilidad CWE-285 (autorización
  incorrecta)
- Compilación afectada registrada: FUXA **1.3.2-2809**
- Detalle: el callback `allowDashboard` que protege `/nodered`
  verifica la firma JWT y nunca inspecciona la identidad
  decodificada ni el nivel de permiso. La ruta `/api/heartbeat` emite
  tokens de invitado válidos para usuarios no autenticados. La cadena
  publicada funciona así: un usuario no autenticado toma un JWT de invitado de
  `/api/heartbeat`, presenta el token a `/nodered`, despliega
  flujos Node-RED maliciosos y ejecuta comandos arbitrarios en
  el host HMI.
- Node-RED es una integración opcional de FUXA, desactivada a menos que
  se habilite explícitamente. La habilitación es el dato del que depende
  el veredicto.

### CVE-2026-42949: discrepancia de autorización en runscript (5.6)

- Aviso: TALOS-2026-2417
- Detalle: una discrepancia de autorización y ejecución en
  `/api/runscript` en la misma compilación permite a un atacante
  no autenticado ejecutar un script privilegiado. La ruta runscript
  **no** depende de la integración Node-RED, por lo que desactivar
  Node-RED nunca cierra el conjunto en una compilación afectada.

### CVE-2026-40063: divulgación de identificadores de script (5.3)

- Aviso: TALOS-2026-2418; debilidad CWE-200
- Detalle: `/nodered/fuxa/scripts` filtra información de scripts a una
  solicitud no autenticada especialmente diseñada: los identificadores
  que necesita la cadena runscript.

### Estado de la corrección: las fuentes están divididas, y los informes lo indican

El registro CVE de CVE-2026-42922 no enumera **ninguna versión corregida**. La
nota del proveedor de Talos indica que el fallo se abordó en FUXA **v1.3.3**:
el middleware rechaza los JWT de invitado y los tokens de actualización y requiere
un usuario autenticado que no sea invitado o una clave API válida. El verificador
codifica ambas afirmaciones, denomina el veredicto corregido
PATCHED-PER-TALOS e imprime la advertencia sobre las fuentes divididas con cada
veredicto corregido en lugar de resolver una cuestión que las fuentes dejan
abierta.

Estado al 27 de noviembre de 2026: sin inclusión en el catálogo CISA Known
Exploited Vulnerabilities, sin explotación en entornos reales
informada en las fuentes consultadas, EPSS 0.55% para CVE-2026-42922.
Los informes del verificador nunca afirman lo contrario.

## Uso

Modo de instancia única: datos a partir de parámetros:

```bash
python3 fuxa_check.py --version 1.3.2-2809 --nodered true --guest-tokens true --exposure internet --name plant-a-hmi-01
python3 fuxa_check.py --version 1.3.3 --nodered true
```

Parámetros: `--version` (versión de FUXA, sufijo de compilación incluido cuando
se conoce), `--nodered` (`true` / `false` / `unknown`),
`--guest-tokens` (`true` / `false` / `unknown`: si
la emisión de tokens de invitado de `/api/heartbeat` está habilitada o se ha
observado), `--exposure` (`internet` / `lan-only` / `localhost` /
`unknown`, solo contexto de severidad, nunca una condición), `--name`
(etiqueta de la instancia), `--json` (salida legible por máquina).

Modo de inventario: un archivo JSON o CSV que suministra el operador:

```bash
python3 fuxa_check.py --inventory samples/exposed-inventory.json
python3 fuxa_check.py --inventory samples/exposed-inventory.csv
python3 fuxa_check.py --inventory samples/patched-disabled-inventory.json
```

La forma JSON es una lista de objetos de instancia, o un objeto con una
lista `instances`. La forma CSV lleva una fila de encabezado. Claves reconocidas:
`name`, `fuxa_version` (alias `version`), `nodered_enabled`
(alias `nodered`), `guest_token_issuance` (alias `guest_tokens`),
`network_exposure` (alias `exposure`). Los valores de tres estados aceptan
booleanos y las grafías habituales (`true/yes/enabled`,
`false/no/disabled`, `unknown`); todo lo no reconocido cuenta como
unknown, nunca como false.

Códigos de salida: `1` cuando alguna instancia verificada devuelve EXPOSED, `0`
cuando ninguna lo hace, `2` ante un error de uso o de entrada.

Salida de ejemplo, modo de instancia única en una instancia expuesta:

```text
Instance: plant-a-hmi-01
CVE: CVE-2026-42922 (FUXA Node-RED authorization bypass)
VERDICT: EXPOSED
Chain: Chain step confirmed on supplied facts: /api/heartbeat guest
token issuance is enabled or observed, so the unauthenticated entry
point of the published chain is open -- an unauthenticated user can
mint a guest JWT and present the token to /nodered.
```

## Veredictos

Clases de versión codificadas en el verificador:

- **Afectada**: exactamente `1.3.2-2809`, la compilación registrada. Las
  fuentes no indican ningún rango afectado, por lo que no se adivina ningún rango:
  las versiones anteriores, otras compilaciones 1.3.2 y un `1.3.2` simple
  sin sufijo de compilación se clasifican todos como unknown.
- **Corregida según Talos**: versión base igual o posterior a `1.3.3`.
- **Unknown**: todo lo demás, incluidas las cadenas no analizables.

| Clase de versión | Node-RED habilitado | Veredicto |
|---|---|---|
| 1.3.2-2809 (afectada) | true | EXPOSED |
| 1.3.2-2809 (afectada) | false | NOT EXPOSED VIA THIS PATH, más una línea CLUSTER RISK para CVE-2026-42949 |
| 1.3.2-2809 (afectada) | unknown | UNKNOWN-NEEDS-MANUAL-CHECK |
| 1.3.3 o posterior | cualquiera | PATCHED-PER-TALOS, con la advertencia sobre las fuentes divididas |
| Cualquier otra versión, o no analizable | cualquiera | UNKNOWN-NEEDS-MANUAL-CHECK |

La emisión de tokens de invitado nunca condiciona el veredicto EXPOSED: el
fallo del callback de solo firma se sostiene por sí solo. Un valor `true`
confirma la cadena no autenticada publicada de principio a fin y
eleva la redacción de urgencia; un valor `false` reduce el punto de
entrada y la salida lo indica; un valor `unknown` deja el paso de la cadena
marcado como no verificado. La exposición de red tampoco cambia nunca
un veredicto: un HMI orientado a internet solo eleva la urgencia.

Corrección asociada a cada veredicto:

- **EXPOSED**: actualizar a 1.3.3 o posterior según la nota del proveedor
  de Talos; hasta entonces, desactivar la integración Node-RED o restringir
  la accesibilidad de `/nodered` y `/api/heartbeat` a redes de operador
  de confianza; requerir usuarios autenticados que no sean invitados o
  claves API válidas; revisar cada flujo Node-RED desplegado en busca de
  flujos desconocidos y eliminar cualquier flujo del que nadie pueda dar cuenta.
- **NOT EXPOSED VIA THIS PATH**: Node-RED desactivado cierra la
  ruta 42922; mantener la integración desactivada a menos que las operaciones
  requieran la integración, restringir la accesibilidad de `/api/runscript`
  (CVE-2026-42949 no necesita Node-RED) y actualizar
  en el ciclo normal.
- **PATCHED-PER-TALOS**: sin acción para el conjunto según la
  nota de Talos; mantener el aviso archivado junto al registro CVE,
  y confirmar el comportamiento corregido del middleware (tokens de invitado y de actualización
  rechazados) donde el acceso lo permita.
- **UNKNOWN-NEEDS-MANUAL-CHECK**: confirmar la versión exacta
  incluido el sufijo de compilación, la habilitación de Node-RED y la emisión de tokens de invitado
  manualmente, y luego volver a ejecutar; restringir la accesibilidad de `/nodered`,
  `/api/heartbeat` y `/api/runscript` como
  precaución hasta que los datos se confirmen.

## Límites

- **Solo datos suministrados.** El verificador nunca sondea una instancia FUXA
  en ejecución. Un veredicto es exactamente tan bueno como los datos de versión,
  habilitación y emisión suministrados; un dato incorrecto produce
  un veredicto incorrecto sin que el verificador pueda detectar el
  error.
- **Fuentes de corrección divididas.** El veredicto corregido se basa en la nota del proveedor
  de Talos únicamente; el registro CVE no enumera ninguna versión corregida.
  Los operadores que necesiten una declaración de corrección confirmada por el proveedor deben
  plantear la cuestión directamente a frangoteam.
- **Una compilación registrada.** Solo 1.3.2-2809 está codificada como
  afectada, porque los avisos nombran esa compilación y no indican ningún
  rango. Los despliegues en otras compilaciones devuelven
  UNKNOWN-NEEDS-MANUAL-CHECK en lugar de un veredicto adivinado.
- **La cobertura del conjunto está ligada a la compilación.** Las líneas de los socios del conjunto
  se imprimen para la compilación afectada. Un veredicto patched-per-Talos
  cubre el conjunto solo en la medida en que la nota de corrección de Talos
  cubre el fallo de /nodered; los socios runscript y de divulgación
  no llevan ninguna declaración de corrección separada en las fuentes
  consultadas.
- **Sin afirmación de explotación.** No constan en el registro ninguna inclusión en CISA KEV ni ningún
  informe de explotación en entornos reales al 27 de noviembre de 2026,
  y ninguna salida del verificador sugiere lo contrario.

## Pruebas

Las pruebas unitarias sin conexión cubren la matriz completa de veredictos (expuesto con
cadena de invitado confirmada, reducida y no verificada; Node-RED
desactivado con la línea de riesgo del conjunto; Node-RED unknown; suelo corregido
y versiones posteriores; versiones unknown), el análisis de versiones
incluido el sufijo de compilación `1.3.2-2809`, la normalización de tres estados y de exposición,
el modo de inventario en JSON y CSV frente a ambos
archivos de ejemplo, los códigos de salida de la CLI y una prueba de protección que confirma que ningún
módulo de red o de subproceso aparece en el código fuente del verificador:

```bash
python3 -m unittest test_fuxa_check -v
```

## Fuentes

- Cisco Talos, TALOS-2026-2419 (CVE-2026-42922): https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2419
- Cisco Talos, TALOS-2026-2417 (CVE-2026-42949): https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2417
- Cisco Talos, TALOS-2026-2418 (CVE-2026-40063): https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2418
- Rapid7, CVE-2026-42922: https://www.rapid7.com/db/vulnerabilities/cve-2026-42922/
- Rapid7, CVE-2026-42949: https://www.rapid7.com/db/vulnerabilities/cve-2026-42949/
- Rapid7, CVE-2026-40063: https://www.rapid7.com/db/vulnerabilities/cve-2026-40063/
- NVD, CVE-2026-42922: https://nvd.nist.gov/vuln/detail/CVE-2026-42922
- NVD, CVE-2026-42949: https://nvd.nist.gov/vuln/detail/CVE-2026-42949
- NVD, CVE-2026-40063: https://nvd.nist.gov/vuln/detail/CVE-2026-40063

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
