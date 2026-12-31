## Qué cambia

<!-- Resumen breve y por qué. -->

## Cómo se ha probado

- [ ] `pytest`
- [ ] `ruff check .` y `ruff format --check .`
- [ ] Tests nuevos para el comportamiento nuevo o el error corregido

## Alcance y seguridad

- [ ] No amplía el alcance: ningún objetivo recibe conexiones fuera del modo Tor y no hay descubrimiento ni recursión
- [ ] Toda conexión saliente pasa por `provider_client.py` o `tor.py` (lo comprueba `test_architecture.py`)
- [ ] El contenido remoto sigue tratándose como no confiable (sin `innerHTML`, sin ejecutar nada descargado)
- [ ] No se guardan credenciales ni secretos nuevos
