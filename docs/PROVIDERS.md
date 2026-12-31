# Proveedores externos: qué sale y quién lo recibe

Revisado el 2026-12-31 a partir del código y, donde se indica, de la documentación pública de cada servicio.
Lo que no se ha podido confirmar aparece como **DESCONOCIDO**.

Todos están **desactivados por defecto** y se habilitan uno a uno: `--providers crtsh` no habilita los demás.

## Matriz

| | `crtsh` | `internet_archive` | `rdap` | `gdelt` |
|---|---|---|---|---|
| Operador | Sectigo | Internet Archive | El registro del TLD | GDELT Project |
| Servidor | `crt.sh` | `web.archive.org` | Según el TLD (tabla inferior) | `api.gdeltproject.org` |
| Dato enviado | Dominio | Dominio | Dominio | Dominio o término libre |
| ¿Recibe tu IP? | **Sí** | **Sí** | **Sí** | **Sí** |
| ¿Revela el indicador? | **Sí** | **Sí** | **Sí** | **Sí**, también nombres o frases |
| ¿Alternativa por Tor en la aplicación? | No | No | No | No |
| ¿Avisa al objetivo? | La aplicación no contacta con él | Igual | Igual | Igual |
| Conservación de registros | DESCONOCIDO | DESCONOCIDO | DESCONOCIDO | DESCONOCIDO |
| Pausa mínima entre consultas | 13 s | 5 s | 5 s | 6 s |

## Peticiones exactas

| Proveedor | Petición para `example.com` |
|---|---|
| `crtsh` | `https://crt.sh/?q=example.com&output=json` |
| `internet_archive` | `https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&output=json&fl=original%2Ctimestamp%2Cstatuscode%2Cmimetype%2Cdigest&collapse=urlkey&limit=1000` |
| `rdap` | `https://rdap.verisign.com/com/v1/domain/example.com` |
| `gdelt` | `https://api.gdeltproject.org/api/v2/doc/doc?query=%22example.com%22&mode=ArtList&format=json&maxrecords=100` |

| TLD | Servidor RDAP |
|---|---|
| com, net | `rdap.verisign.com` |
| org | `rdap.publicinterestregistry.org` |
| info | `rdap.identitydigital.services` |
| dev, app | `pubapi.registry.google` |
| xyz | `rdap.centralnic.com` |

Para ver la de cualquier indicador sin enviar nada:

```bash
tor-osint query crtsh example.com --dry-run
```

## Información transmitida

**Al proveedor**, en una única petición GET por HTTPS:

- La URL anterior, con el indicador.
- `Host`, `Accept`, `Accept-Encoding: identity`, `Connection: close`.
- `User-Agent: tor-osint/<versión>`. Indica qué herramienta usas, no quién eres.

No se envían cookies, credenciales, `Referer`, notas, etiquetas, otros indicadores ni nombres de la investigación.

**Lo que el proveedor obtiene además**, por el hecho de conectar: tu IP pública (y con ella tu operador y ubicación
aproximada), la hora y las características de la conexión TLS. Puede relacionar entre sí todas tus consultas.

**Lo que ven terceros:** tu resolutor DNS y tu red ven que contactas con, por ejemplo, `crt.sh`. No ven el
indicador, que viaja cifrado.

**Lo que queda en tu equipo:** la fuente, la respuesta y una entrada de auditoría con el indicador.

## Notas por proveedor

- **`crtsh`.** La [política de privacidad de Sectigo](https://sectigo.com/privacy-policy) incluye crt.sh y cita la
  dirección IP entre los datos de sus registros, sin indicar el plazo de conservación. El
  [límite publicado en 2023](https://groups.google.com/g/crtsh/c/QXQFoy331pE) es de 5 consultas por minuto e IP.
- **`internet_archive`.** Consulta el índice; no pide que se capture nada. No se ha podido leer su política actual.
- **`rdap`.** Quien recibe la consulta es el registro oficial del TLD. La
  [política de Verisign](https://verisign.com/privacy) cita la IP entre los datos técnicos, pero no aclara si cubre
  RDAP. Las políticas de los demás registros no se han revisado.
- **`gdelt`.** Es el más sensible: admite texto libre, así que puede revelar el nombre de una persona u
  organización. No se ha encontrado una política sobre los registros de esta API. `gdeltcloud.com` es otro servicio.

## Tor

Los proveedores **no** se consultan por Tor. Haría falta añadir ese transporte, y ocultaría tu IP, no el indicador.
Que acepten conexiones desde nodos de salida es DESCONOCIDO. Internet Archive tiene
[dirección onion oficial](https://help.archive.org/help/does-the-internet-archive-have-an-onion-address/); no se ha
comprobado si ofrece este índice.

| Contacto por Tor | Se activa con | Quién lo recibe | ¿Tu IP? | ¿Revela el indicador? |
|---|---|---|---|---|
| Fuente onion | `crawl`, o `--providers tor` en `collect` y la web | El servicio investigado | No | El propio servicio ve la visita |
| `https://check.torproject.org/api/ip` | `tor-check` | Tor Project | No, la del nodo de salida | No se envía ninguno |

Si Tor falla, la consulta termina con error. **No hay conexión directa de respaldo**
(`test_tor_failure_never_falls_back_to_a_direct_connection`).

## Controles

| Control | Terminal | Web |
|---|---|---|
| Activación por proveedor | `--providers` | Solo al arrancar |
| Aviso antes de consultar | `[AVISO]` antes de cada conexión | Hay que aceptarlo; sin aceptación el servidor responde 428 |
| Actividad externa | `tor-osint audit --network` | Auditoría → Solo actividad externa |
| Tor habilitado | `tor-osint providers` | Distintivo «Tor activo» |

## Pruebas reales

La suite no usa proveedores reales. Estas consultas se hacen a mano, de una en una y con un dominio propio.

| Proveedor | Estado |
|---|---|
| `crtsh` | Pendiente |
| `rdap` | Pendiente |
| `internet_archive` | Pendiente |
| `gdelt` | Pendiente |
