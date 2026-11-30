# The Lucky Turkey — Análisis de tráfico de red

Investigación de una alerta de seguridad relacionada con posible actividad de **NetSupport RAT**, a partir del análisis de una captura de tráfico (PCAP).

> Proyecto práctico de análisis de red con Wireshark y TShark. El trabajo se ha realizado sobre una captura existente y de forma pasiva: no se ha ejecutado malware ni se ha generado tráfico malicioso.

---

## Índice

- [1. Resumen de la investigación](#1-resumen-de-la-investigación)
- [2. Escenario](#2-escenario)
- [3. Entorno y herramientas](#3-entorno-y-herramientas)
- [4. Cómo he realizado el análisis](#4-cómo-he-realizado-el-análisis)
- [5. Análisis de la comunicación](#5-análisis-de-la-comunicación)
- [6. Identificación del equipo](#6-identificación-del-equipo)
- [7. Cronología](#7-cronología)
- [8. Indicadores y datos relevantes](#8-indicadores-y-datos-relevantes)
- [9. Evidencias y archivos](#9-evidencias-y-archivos)
- [10. Conclusiones](#10-conclusiones)
- [11. Limitaciones](#11-limitaciones)
- [12. Fuente](#12-fuente)

---

## 1. Resumen de la investigación

En esta investigación he analizado una captura de tráfico en la que se había detectado una posible comunicación relacionada con **NetSupport RAT**. El objetivo era comprobar qué estaba ocurriendo, localizar el equipo interno implicado y reunir evidencias que permitieran describir la actividad.

El análisis permitió identificar tráfico HTTP entre el equipo interno `10.11.10.147` y la dirección externa `93.152.209.36`. En las peticiones aparecía el identificador `NetSupport Manager/1.3` y, en una respuesta del servidor, `NetSupport Gateway/1.92 (Windows NT)`.

Los principales resultados fueron:

| Hallazgo | Resultado |
|---|---|
| Equipo interno | `10.11.10.147` |
| Dirección externa | `93.152.209.36` |
| Peticiones HTTP POST identificadas | 125 |
| Ruta solicitada | `/fakeurl.htm` |
| User-Agent | `NetSupport Manager/1.3` |
| Identificación del servidor | `NetSupport Gateway/1.92 (Windows NT)` |
| Primera petición POST | `2026-11-10 19:22:07.728744 CET` |
| Última petición POST | `2026-11-10 21:24:25.096613 CET` |
| Hostname identificado | `DESKTOP-5OMVI3L` |
| Cuenta observada en Kerberos | `edward.winslow` |

Los datos son compatibles con la alerta original de actividad relacionada con NetSupport. Aun así, la captura por sí sola no permite determinar cómo llegó el programa al equipo, quién controlaba la conexión ni qué información contenía todo el tráfico intercambiado.

## 2. Escenario

El punto de partida es el ejercicio **The Lucky Turkey**, publicado por Malware-Traffic-Analysis.net el 10 de noviembre de 2026.

El escenario plantea que un SOC recibe una alerta por posible actividad de NetSupport RAT asociada a la dirección `93.152.209.36`, con el puerto `443` indicado en la alerta. A partir de esa información, se proporciona una captura de red para investigar la comunicación.

El entorno descrito en el ejercicio incluye:

| Elemento | Valor |
|---|---|
| Red interna | `10.11.10.0/24` |
| Dominio Active Directory | `theluckyturkey.com` |
| Controlador de dominio | `10.11.10.10` |
| Nombre del controlador | `LUCKYTURKEY-DC` |
| Gateway | `10.11.10.1` |
| IP indicada en la alerta | `93.152.209.36` |

La investigación se centró en responder a estas preguntas: cuándo comenzó la comunicación NetSupport, qué equipo interno participó, qué dirección MAC y hostname tenía y qué cuenta de usuario aparecía en el tráfico de autenticación.

## 3. Entorno y herramientas

He realizado el análisis desde Ubuntu utilizando principalmente estas herramientas:

- **Wireshark:** inspección de paquetes, análisis de protocolos, cabeceras HTTP y conversaciones TCP.
- **TShark:** consultas desde terminal, extracción de campos y generación de la cronología en CSV.
- **Herramientas de Linux:** gestión de archivos y tratamiento de los resultados.

En Wireshark he utilizado, entre otras funciones, los filtros de visualización, la inspección de paquetes y **Follow TCP Stream**. Con TShark he consultado estadísticas de protocolos, endpoints y conversaciones, además de extraer las peticiones HTTP.

## 4. Cómo he realizado el análisis

He seguido el tráfico desde una visión general hasta centrarme en la comunicación señalada por la alerta:

1. Comprobé los metadatos de la captura y calculé su hash SHA-256.
2. Revisé la distribución de protocolos, los endpoints y las conversaciones IP para entender qué equipos aparecían en la captura.
3. Busqué la actividad relacionada con `93.152.209.36`.
4. Inspeccioné las peticiones y respuestas HTTP, así como el contenido de la conversación TCP.
5. Busqué información de ARP y NBNS para relacionar la IP interna con una dirección MAC y un hostname.
6. Revisé los mensajes Kerberos para identificar las cuentas que aparecían en la autenticación.
7. Extraje las peticiones POST y organicé sus marcas de tiempo en un archivo CSV.
8. Reuní las evidencias principales y documenté los indicadores observados.

Todo el análisis se ha hecho sobre el PCAP, sin ejecutar muestras ni interactuar con la infraestructura externa.

## 5. Análisis de la comunicación

### 5.1. Equipos que intervienen

La comunicación que centra la investigación aparece entre estas dos direcciones:

- **Origen interno:** `10.11.10.147`
- **Destino externo:** `93.152.209.36`

En el tráfico inspeccionado se observan peticiones HTTP POST dirigidas a:

```text
http://93.152.209.36/fakeurl.htm
```

La alerta original mencionaba el puerto `443`, pero el intercambio analizado se puede leer como HTTP y muestra cabeceras HTTP visibles. Por este motivo, no describo esta comunicación como HTTPS. La diferencia entre el puerto indicado en la alerta y el protocolo que se observa en el flujo es un punto que conviene tener presente; con el análisis realizado no he establecido una explicación definitiva para esa diferencia.

### 5.2. Identificación de NetSupport

Las peticiones HTTP incluyen estos campos:

| Campo | Valor observado |
|---|---|
| Método | `POST` |
| URI | `/fakeurl.htm` |
| User-Agent | `NetSupport Manager/1.3` |
| Content-Type | `application/x-www-form-urlencoded` |
| IP de origen | `10.11.10.147` |
| IP de destino | `93.152.209.36` |

En una respuesta del servidor aparece la cabecera:

```http
Server: NetSupport Gateway/1.92 (Windows NT)
```

La respuesta también incluye el estado `200 OK`. La combinación del User-Agent del cliente y la identificación del servidor es una evidencia sólida de que en el intercambio interviene software NetSupport.

**Capturas:**

| Evidencia | Qué muestra |
|---|---|
| ![Primera petición HTTP](screenshots/01-netsupport-first-http-request.png) | Primera petición HTTP POST identificada. |
| ![Identificación HTTP](screenshots/02-netsupport-http-identification.png) | Campos de la petición y User-Agent. |
| ![Respuesta del servidor](screenshots/03-netsupport-server-response.png) | Respuesta HTTP con la cabecera de NetSupport Gateway. |

### 5.3. Contenido de la conversación

Al revisar el flujo TCP observé un intercambio que incluye estos valores:

```text
Petición inicial:  CMD=POLL
Respuesta:         CMD=ENCD
Peticiones posteriores: CMD=ENCD, ES=1 y DATA=...
```

El patrón se repite en distintas peticiones. El campo `DATA` no aparece como contenido legible en el flujo que he inspeccionado, por lo que no he podido determinar qué información contiene. Tampoco he descifrado ni interpretado el funcionamiento interno de esos campos.

La repetición de las peticiones es compatible con una comunicación periódica de la aplicación, pero no permite por sí sola explicar todas las funciones del protocolo ni confirmar qué datos se intercambiaron.

### 5.4. Frecuencia y duración

He identificado **125 peticiones HTTP POST** entre `10.11.10.147` y `93.152.209.36`.

| Dato | Resultado |
|---|---|
| Primera petición | `2026-11-10 19:22:07.728744 CET` |
| Última petición | `2026-11-10 21:24:25.096613 CET` |
| Número de peticiones | 125 |
| Ruta | `/fakeurl.htm` |
| Periodicidad observada | Aproximadamente 60 segundos |

Las peticiones siguen un patrón cercano al minuto, aunque hay pequeñas variaciones entre unas y otras. La lista completa, con sus marcas de tiempo y números de paquete, está en `analysis/netsupport_timeline.csv`.

## 6. Identificación del equipo

Una vez localizada la comunicación, busqué más información sobre el equipo que la originaba.

### 6.1. Dirección MAC

Mediante los paquetes ARP de la captura encontré esta asociación:

| IP | MAC |
|---|---|
| `10.11.10.147` | `00:12:f0:e5:17:43` |

![Identificación IP y MAC](screenshots/04-host-ip-mac-identification.png)

### 6.2. Hostname

La inspección del tráfico NBNS permitió asociar la dirección IP con el nombre:

```text
DESKTOP-5OMVI3L
```

![Identificación del hostname](screenshots/05-hostname-identification.png)

### 6.3. Información de Active Directory y Kerberos

También revisé el tráfico Kerberos entre el equipo y el controlador de dominio `10.11.10.10` (`LUCKYTURKEY-DC`). En la captura aparecen el dominio `THELUCKYTURKEY.COM` y la cuenta de equipo:

```text
DESKTOP-5OMVI3L$
```

El símbolo `$` al final identifica una cuenta de equipo de Active Directory.

En otro intercambio Kerberos aparece el principal:

```text
edward.winslow
```

La secuencia relevante contiene una solicitud AS-REQ, una respuesta `KRB5KDC_ERR_PREAUTH_REQUIRED`, una nueva solicitud AS-REQ y una respuesta AS-REP. Esta última indica que el controlador de dominio emitió una respuesta de autenticación para el principal solicitado.

![Cuenta observada en Kerberos](screenshots/06-kerberos-user-identification.png)

![Preautenticación Kerberos](screenshots/07-kerberos-preauthentication.png)

![Respuesta AS-REP](screenshots/08-kerberos-as-rep.png)

Esta información permite relacionar la cuenta `edward.winslow` con una autenticación Kerberos observada desde el entorno investigado. No demuestra que esa persona estuviera utilizando físicamente el equipo ni que iniciara o controlara la comunicación NetSupport.

## 7. Cronología

He reunido los eventos más relevantes de la captura en esta tabla. Las horas están expresadas en CET (UTC+1).

| Hora | Paquete(s) | Evento |
|---|---:|---|
| 19:19:55.133447 | 58 | Petición HTTP a `/connecttest.txt`. |
| 19:19:56.242421 | 99–100 | Intercambio Kerberos inicial y respuesta `KRB5KDC_ERR_PREAUTH_REQUIRED`. |
| 19:19:56.256856 | 115–120 | Intercambios Kerberos posteriores, incluido un AS-REP. |
| 19:20:14.476774 | 902 | AS-REQ asociado a `edward.winslow`. |
| 19:20:14.477739 | 903 | Respuesta `KRB5KDC_ERR_PREAUTH_REQUIRED`. |
| 19:20:14.483938 | 910–912 | Nueva solicitud AS-REQ y respuesta AS-REP. |
| 19:22:07.728744 | 24675 | Primera petición POST identificada como parte de la comunicación NetSupport. |
| 19:22:07.908587 | 24678 | Segunda petición POST. |
| 19:22:08.272848 | 24682 | Tercera petición POST. |
| 19:23:08.367557 | 24845 | Petición POST posterior dentro del patrón periódico. |
| 21:24:25.096613 | 30177 | Última petición POST identificada. |

La actividad Kerberos aparece antes de la primera petición POST identificada. La proximidad temporal aporta contexto, pero no es suficiente para afirmar que exista una relación causal entre ambos eventos.

## 8. Indicadores y datos relevantes

Estos son los principales valores que he extraído de la comunicación:

| Tipo | Valor | Por qué es relevante |
|---|---|---|
| IP externa | `93.152.209.36` | Destino de la comunicación HTTP investigada. |
| URI | `http://93.152.209.36/fakeurl.htm` | Ruta solicitada en las 125 peticiones POST identificadas. |
| User-Agent | `NetSupport Manager/1.3` | Identificación del cliente en las peticiones. |
| Server header | `NetSupport Gateway/1.92 (Windows NT)` | Identificación incluida en una respuesta HTTP inspeccionada. |

Los valores están recogidos en `iocs/iocs.csv`.

También he documentado los datos que permiten identificar el equipo interno:

| Tipo | Valor | Fuente observada |
|---|---|---|
| IP interna | `10.11.10.147` | Comunicación HTTP |
| MAC | `00:12:f0:e5:17:43` | ARP |
| Hostname | `DESKTOP-5OMVI3L` | NBNS |
| Cuenta de equipo | `DESKTOP-5OMVI3L$` | Kerberos |
| Cuenta de usuario | `edward.winslow` | Kerberos AS-REQ / AS-REP |
| Dominio | `THELUCKYTURKEY.COM` | Kerberos |

Es importante distinguir entre los indicadores relacionados con la comunicación y los datos de identificación del equipo. Además, que un valor aparezca en este análisis no significa que sea malicioso por sí mismo. Su relevancia depende del contexto y de las evidencias que lo acompañan.

## 9. Evidencias y archivos

La investigación contiene los siguientes archivos de apoyo:

```text
01-lucky-turkey/
├── analysis/
│   └── netsupport_timeline.csv
├── evidence/
│   └── traffic.pcap  (copia local; no se publica en GitHub)
├── iocs/
│   └── iocs.csv
├── screenshots/
│   ├── 01-netsupport-first-http-request.png
│   ├── 02-netsupport-http-identification.png
│   ├── 03-netsupport-server-response.png
│   ├── 04-host-ip-mac-identification.png
│   ├── 05-hostname-identification.png
│   ├── 06-kerberos-user-identification.png
│   ├── 07-kerberos-preauthentication.png
│   └── 08-kerberos-as-rep.png
└── README.md
```

### Archivos generados

- `analysis/netsupport_timeline.csv`: contiene las 125 peticiones POST identificadas, con número de paquete, fecha, IP de origen y destino, método HTTP, URI y User-Agent.
- `iocs/iocs.csv`: inventario de los cuatro indicadores relacionados con la comunicación.
- `screenshots/`: capturas de Wireshark que respaldan los principales hallazgos descritos en el README.

### Integridad de la captura

Estos son los datos registrados para el PCAP original:

| Dato | Valor |
|---|---|
| Archivo | `traffic.pcap` |
| Número de paquetes | 30.182 |
| Tamaño | 31.077.208 bytes |
| Inicio de la captura | `2026-11-10 19:19:52.691329 CET` |
| Final de la captura | `2026-11-10 21:24:53.906422 CET` |
| Duración | 2 horas, 5 minutos y 1 segundo |
| SHA-256 | `b52bd2a4ec9d747266206e10df01283197cc3e8ace8af20f1c1e5fb8f0b61533` |

El hash SHA-256 se volvió a calcular durante la revisión y coincidió con el valor registrado. Sirve para comprobar que el archivo utilizado mantiene el mismo contenido que cuando se calculó ese hash; por sí solo no demuestra la autenticidad ni el origen de la captura.

El PCAP original se conserva como evidencia local. No se incluye en el repositorio público; se puede consultar la fuente original en el apartado [Fuente](#12-fuente).

## 10. Conclusiones

El análisis ha permitido identificar una comunicación HTTP entre el equipo `10.11.10.147` y la dirección externa `93.152.209.36` con varios elementos que apuntan a software NetSupport: el User-Agent `NetSupport Manager/1.3`, la cabecera `NetSupport Gateway/1.92 (Windows NT)` y un patrón repetido de peticiones POST a `/fakeurl.htm`.

En total he localizado 125 peticiones, distribuidas durante algo más de dos horas y con una periodicidad aproximada de un minuto. También he podido relacionar la IP interna con la MAC `00:12:f0:e5:17:43` y el hostname `DESKTOP-5OMVI3L`. Por otro lado, el tráfico Kerberos contiene una autenticación asociada a `edward.winslow`.

En conjunto, los resultados son coherentes con la alerta original de posible actividad NetSupport RAT. La captura permite describir la comunicación e identificar el equipo desde el que se observa, pero no basta para confirmar todos los detalles del incidente ni atribuir la actividad a una persona concreta.

## 11. Limitaciones

El análisis tiene varias limitaciones que conviene tener en cuenta:

- **Contenido de `DATA`:** no he conseguido interpretar el contenido de este campo, por lo que no puedo decir qué información se intercambió.
- **Equipo:** no he analizado registros de Windows, procesos, memoria, disco ni mecanismos de persistencia.
- **Origen de la actividad:** la captura no permite determinar cómo se instaló o ejecutó NetSupport.
- **Atribución de usuario:** la presencia de `edward.winslow` en Kerberos no demuestra que esa persona iniciara la actividad.
- **Infraestructura externa:** no he identificado quién controla o posee `93.152.209.36`.
- **Alcance:** no he comprobado si otros equipos del entorno estaban afectados.
- **Puerto y protocolo:** la alerta señala el puerto `443`, mientras que el flujo inspeccionado muestra contenido HTTP legible. No he determinado el motivo de esta diferencia.

Para ampliar la investigación sería necesario complementar el análisis de red con evidencias del propio equipo Windows y del entorno de Active Directory.

## 12. Fuente

- **Ejercicio:** [Malware-Traffic-Analysis.net — The Lucky Turkey (10 de noviembre de 2026)](https://www.malware-traffic-analysis.net/2026/11/10/index.html)
- **Captura original:** distribuida desde la página del ejercicio. El PCAP no se incluye en este repositorio.

---

*Investigación realizada como proyecto práctico de aprendizaje en análisis de tráfico de red y respuesta a alertas de seguridad.*
