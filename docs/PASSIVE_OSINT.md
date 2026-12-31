# Modelo pasivo

## Garantía

tor-osint no abre conexiones HTTP, DNS, SOCKS ni de ningún otro tipo hacia el dominio, IP, URL o
servicio onion investigado. El indicador es un dato: solo puede salir del equipo como parámetro de una
consulta a un proveedor registrado y habilitado.

## Proveedores registrados

| Id | Servicio | Única petición permitida | Admite |
|---|---|---|---|
| `crtsh` | Certificate Transparency | `https://crt.sh/?q=…&output=json` | dominio |
| `internet_archive` | Índice de capturas | `https://web.archive.org/cdx/search/cdx?url=…` | dominio |
| `rdap` | Datos registrales | `<registro del TLD>/domain/…` (com, net, org, info, dev, app, xyz) | dominio |
| `gdelt` | Menciones en prensa | `https://api.gdeltproject.org/api/v2/doc/doc?query="…"` | término |

RDAP consulta directamente a cada registro, según la [lista de IANA](https://data.iana.org/rdap/dns.json).
No se usa `rdap.org` porque responde con redirecciones, que aquí están prohibidas.

Añadir un proveedor exige editar `passive_policy.py` y confirmar que la consulta no hace que visite,
escanee ni resuelva el objetivo.

## Controles

| Control | Dónde | Prueba |
|---|---|---|
| Red desactivada por defecto; se habilita al arrancar, no desde la web | `config.py` | `test_disabled_provider_never_connects` |
| La política construye la URL y rechaza cualquier otra, también del mismo host | `passive_policy.py` | `test_only_the_exact_provider_url_is_allowed` |
| `.onion`, IPs y nombres internos no se envían | `passive_policy.py` | `test_private_onion_and_ip_indicators_never_leave` |
| Sin redirecciones, proxies del entorno, cookies ni credenciales | `provider_client.py` | `test_redirects_are_never_followed`, `test_query_sends_only_the_indicator` |
| Una sola resolución DNS, solo IPs públicas, conexión a la IP validada | `provider_client.py` | `test_dns_pointing_inside_the_network_is_blocked` |
| Certificado TLS válido para el proveedor | `provider_client.py` | `test_certificate_must_match_provider` |
| Límite de tiempo total, tamaño, tipo de contenido y estructura | `provider_client.py`, `connectors.py` | `test_bad_responses_are_errors`, `test_connectors_reject_unexpected_structures` |
| Auditoría antes de conectar: sin registro no hay consulta | `provider_client.py` | `test_query_is_not_sent_if_it_cannot_be_audited` |
| Solo un módulo puede abrir conexiones | todo el paquete | `test_architecture.py` |
| Barrera de proceso para cualquier otra conexión o DNS | `network_guard.py` | `test_process_guard_blocks_everything_else` |
| Contenedores `web` y `cli` sin salida | `docker-compose.yml` | trabajo «Docker aislado» del CI |

## Límites

- **La barrera de proceso no es un cortafuegos.** Usa eventos de auditoría de Python. Una extensión
  nativa que llame directamente al sistema operativo no los genera. Se activa en el comando
  `tor-osint`; quien importe el paquete como biblioteca debe llamar a `network_guard.install()`.
- **El servicio `query` de Docker tiene salida general.** Docker no filtra por destino; en ese
  contenedor la restricción la aplica la aplicación. Para más garantías, usa un cortafuegos externo.
- **El servicio `web` de Docker bloquea la salida quitando el NAT.** Impide llegar a Internet, no a
  otros servicios del propio equipo anfitrión.
- **No hay anonimato.** El proveedor conoce tu IP y el indicador, y trata esos datos según sus normas.
- **Abrir el navegador** (`web --open`) es una acción de tu sistema, fuera de la barrera.

## Fuera de alcance

Crawler, descubrimiento de servicios, escaneo de puertos, DNS directo, comprobaciones contra el
objetivo, inicio de sesión, formularios, fuerza bruta, explotación y descarga de las URLs encontradas.
Las respuestas RDAP guardan el registrador, no los contactos personales.
