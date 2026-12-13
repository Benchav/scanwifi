# Deteccion de Intrusos e Inventario de Confianza

El modulo de validacion contrasta cada dispositivo descubierto en el escaneo contra una base de datos local SQLite (`data/scanwifi.db`).

## Estados de clasificacion

| Estado | Significado | Criterio de asignacion |
| :--- | :--- | :--- |
| `AUTORIZADO` | Dispositivo real validado | Es el equipo local que ejecuta el escaner, o su MAC esta registrada con `trusted=1` y coincide con el perfil esperado. |
| `SIN VALIDAR` | Pendiente de revision inicial | Aparece cuando el inventario (`known_devices`) aun esta vacio porque todavia no se ha ejecutado `baseline` o `trust`. |
| `INTRUSO` | Dispositivo no reconocido o bloqueado | Con inventario activo, toda MAC no registrada en `known_devices`, sin MAC resuelta, o marcada con `--block`. |
| `SOSPECHOSO` | Anomalia o posible rotacion de MAC | MAC registrada pero con cambio de OS/categoria esperada, o MAC aleatoria (`LAA`) cuya huella L7 coincide con un dispositivo conocido. |
| `GATEWAY` | Puerta de enlace sin enrolar | Router detectado como default gateway que aun no ha sido confirmado con `trust` o `baseline`. |

## Manejo de MAC aleatoria en telefonos (iOS y Android)

Los telefonos modernos habilitan por defecto direcciones Wi-Fi privadas/aleatorias (bit LAA activo). Esto provoca que un mismo telefono pueda presentar una MAC distinta en ciertos eventos, generando alertas si se compara solo la MAC.

`scanwifi` aborda este escenario en dos niveles:
1. **Identificacion explicita `(LAA)`:** en la tabla de resultados y en `inspect` se indica cuando una MAC es aleatoria para evitar confusion al buscar la etiqueta fisica del fabricante.
2. **Seguimiento secundario por huella L7 (`fingerprint_id`):** cuando un dispositivo expone identificadores estables de capa de aplicacion (como el `UDN` de UPnP o la combinacion consistente de hostname mDNS + marca + modelo), el sistema marca `SOSPECHOSO` indicando la coincidencia probable en lugar de perder todo contexto.

**Recomendacion operativa:** en tu red domestica o privada de confianza, desactivar la opcion "Direccion Wi-Fi privada / MAC aleatoria" unicamente para tu SSID propio garantiza una asociacion 1:1 permanente por MAC fisica.

## Esquema de base de datos SQLite

`SqliteTrustRepository` mantiene tres tablas en `data/scanwifi.db`:
- `known_devices`: inventario autorizado (`mac`, `alias`, `owner`, `expected_category`, `expected_os`, `trusted`, `fingerprint_id`, `last_ip`, `first_seen`, `last_seen`).
- `scan_runs`: bitacora historica de auditorias ejecutadas (`scan_id`, timestamps, duracion, subred, totales e intrusos).
- `device_observations`: instantanea JSON completa (`DeviceProfile`) por host y ejecucion, utilizada por `scanwifi inspect`.

## Monitoreo continuo (`watch`)

El comando `scanwifi watch --interval 60` ejecuta ciclos periodicos de auditoria en modo rapido, mantiene en memoria las MACs ya alertadas durante la sesion y distingue entre apariciones nuevas (`[NUEVO]`) y dispositivos no autorizados que siguen conectados (`[ACTIVO]`).
