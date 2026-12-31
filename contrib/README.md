# Consultas programadas

Ejecutan `tor-osint collect`: una consulta por cada fuente **activa** de los orígenes habilitados, sin recursión.
Solo se usan los proveedores indicados en `TOR_OSINT_PROVIDERS`. Cada consulta revela al proveedor
el indicador y tu IP: programa solo lo que quieras repetir.

## systemd (recomendado, como usuario, sin root)

```bash
mkdir -p ~/.config/systemd/user
cp contrib/systemd/tor-osint-collect.{service,timer} ~/.config/systemd/user/
# Edita WorkingDirectory, ExecStart y TOR_OSINT_PROVIDERS si hace falta
systemctl --user daemon-reload
systemctl --user enable --now tor-osint-collect.timer
journalctl --user -u tor-osint-collect.service    # salida de cada ejecución
```

Para que funcione sin sesión abierta: `sudo loginctl enable-linger $USER`.

Para visitar también tus fuentes onion, añade `tor` a `TOR_OSINT_PROVIDERS`. Necesita Tor en marcha.

## cron

Ver `cron.example`.

## Docker

```bash
docker compose run --rm query collect    # proveedores
docker compose run --rm crawl crawl      # fuentes onion, por Tor
```

Después, `tor-osint changes` muestra qué cambió y `tor-osint alerts` las coincidencias nuevas.
