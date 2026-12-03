# Recopilación OSINT pasiva

## Garantía de diseño

La aplicación no debe abrir conexiones HTTP, HTTPS, DNS, SOCKS ni sockets hacia el dominio,
IP, URL o infraestructura investigada. El indicador se trata como dato y solo puede
aparecer en parámetros o cuerpos enviados a un proveedor registrado.

Las primeras fuentes registradas son servicios de consulta de datos publicados:
- crt.sh: registros de Certificate Transparency.
- Internet Archive: índices históricos de capturas.
- RDAP: datos registrales servidos por el proveedor RDAP.
- GDELT: índice de noticias y menciones públicas.

La allowlist es deliberadamente cerrada. Añadir una fuente exige revisar su comportamiento,
API, términos de uso y confirmar que no visita, escanea, resuelve ni analiza en tiempo real
el objetivo como efecto de la consulta.

## Controles obligatorios

- HTTPS y puerto 443 únicamente.
- Host exacto incluido en `PROVIDER_HOSTS`; no se permiten subdominios arbitrarios.
- Sin credenciales embebidas, fragmentos ni proveedores no registrados.
- Redirecciones deshabilitadas; una respuesta 3xx se considera error.
- Timeout limitado.
- No se permite que un conector construya una URL a partir del indicador.
- El indicador nunca se convierte en host, destino de socket o URL de navegación.
- Cualquier operación no clasificada se rechaza.

## Límite de la garantía

Esta política valida peticiones antes de que un conector las ejecute. No es un cortafuegos
del sistema operativo y no puede impedir que código ajeno a esta capa abra sockets.
La garantía completa requiere que todos los conectores usen un único cliente de proveedor,
pruebas de integración que intercepten el transporte y controles de salida de red en Docker
o en el sistema anfitrión.

Consultar un proveedor revela a ese proveedor el indicador y la IP de salida del investigador.
La herramienta no puede prometer anonimato ni controlar el tratamiento posterior del dato
por terceros.

## Fuera de alcance

No se incluyen crawler, escaneo de puertos, consultas DNS directas, comprobaciones TLS/HTTP
contra el objetivo, login, envío de formularios, fuerza bruta, scraping de perfiles ni
descarga de contenido desde URLs encontradas. Los datos sobre personas deben limitarse a
información pública pertinente; no se deben agregar credenciales, datos sensibles ni
localización privada.
