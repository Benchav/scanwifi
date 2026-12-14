# Deteccion de Intrusos e Inventario de Confianza

El modulo de validacion contrasta cada dispositivo descubierto en el escaneo contra una base de datos local SQLite (`data/scanwifi.db`).

## Estados de clasificacion

| Estado | Significado | Criterio de asignacion |
| :--- | :--- | :--- |
| `AUTORIZADO` | Dispositivo real validado | Es el equipo local que ejecuta el escaner, o su MAC esta registrada con `trusted=1` y coincide con el perfil esperado. |
| `SIN VALIDAR` | Pendiente de revision inicial | Aparece cuando el inventario (`known_devices`) aun esta vacio porque todavia no se ha ejecutado `baseline` o `trust`. |
| `NO RECONOCIDO` | Equipo nuevo, MAC privada rotada o host sin identidad verificada | Con inventario activo, una MAC no registrada, una MAC aleatoria nueva o un host sin MAC resuelta. No implica que sea malicioso. |
| `SOSPECHOSO` | Anomalia o posible rotacion de MAC | MAC registrada pero con cambio de OS/categoria esperada, o MAC aleatoria (`LAA`) cuya huella L7 coincide con un dispositivo conocido. |
| `INTRUSO` | Dispositivo bloqueado explicitamente | Solo se asigna cuando la MAC o su identidad esta marcada con `trusted=0` / `--block` desde el panel o CLI. |
| `GATEWAY` | Puerta de enlace sin enrolar | Router detectado como default gateway que aun no ha sido confirmado con `trust` o `baseline`. | |

## Manejo de MAC aleatoria en telefonos (iOS y Android)

Los telefonos modernos habilitan por defecto direcciones Wi-Fi privadas/aleatorias (bit LAA activo). Esto provoca que un mismo telefono pueda presentar una MAC distinta en ciertos eventos, generando alertas si se compara solo la MAC.

`scanwifi` aborda este escenario en dos niveles:
1. **Identificacion explicita `(LAA)`:** en la tabla de resultados y en `inspect` se indica cuando una MAC es aleatoria para evitar confusion al buscar la etiqueta fisica del fabricante.
2. **Seguimiento secundario por huella L7 (`fingerprint_id`):** cuando un dispositivo expone identificadores estables de capa de aplicacion (como el `UDN` de UPnP o la combinacion consistente de hostname mDNS + marca + modelo), el sistema marca `SOSPECHOSO` indicando la coincidencia probable en lugar de perder todo contexto.
3. **Identidades multi-MAC:** si el equipo cambio su MAC privada, en la ficha se vincula la MAC nueva con la identidad del equipo conocido. La tabla `device_identities` y la columna `known_devices.identity_id` hacen que el nombre, la autorizacion y el bloqueo se compartan entre todas sus MAC. Si la MAC rota de nuevo, se repite el vinculo con la nueva.

**Recomendacion operativa:** en tu red domestica o privada de confianza, desactivar la opcion "Direccion Wi-Fi privada / MAC aleatoria" unicamente para tu SSID propio garantiza una asociacion 1:1 permanente por MAC fisica.

## Flujo desde el panel web

En **Scan WiFi JoshBen**:

1. Ejecuta un escaneo desde **Resumen**.
2. Ve a **Dispositivos** y abre cada equipo para revisar su evidencia.
3. Pulsa **Autorizar** en la ficha del dispositivo, o **Crear linea base** para aprobar todos los equipos actuales.
4. A partir de ese momento, las MACs no registradas se marcan como `NO RECONOCIDO`. Si es un telefono que roto su MAC, usa **Vincular a un equipo conocido** y **Vincular y autorizar**.
5. Usa **Bloquear** para marcar explicitamente una MAC/identidad como no autorizada (estado `INTRUSO`) y **Quitar** para eliminar un registro.

El estado se recalcula contra el inventario actual cada vez que se consulta un reporte, incluidos los escaneos historicos.

Si un dispositivo no expone nombre, el panel no inventa uno: muestra `Nombre no expuesto`, IP, MAC, fabricante, tipo, servicios, primera/ultima vez y, si el router lo permite, banda/RSSI. Para vincularlo con un equipo fisico se usa **Validar por presencia**: apagar el Wi-Fi del equipo y observar que IP desaparece.

## Bloqueo y desbloqueo

- **Bloquear en inventario** solo afecta al inventario local y las alertas; no expulsa al dispositivo de la red.
- **Bloquear en router** solo aparece si el router autenticado expone un metodo validado:
  - Control de acceso Wi-Fi (`/1/Device/WiFi/AccessControl`) con politicas `Allow All`, `Block Listed` y `Allow Listed`.
  - Pausa de Internet (`/1/Device/Hosts/Pause`) para hosts conectados.
- Antes de escribir se obtiene el token CSRF; despues se relee el estado del router para confirmar el cambio. Si el router no confirma, la app devuelve error y no cambia el inventario local.
- **Desbloquear en router** revierte la regla Wi-Fi o envia `Resume` a la pausa, verifica el estado y actualiza el inventario local.
- No se permite bloquear desde la app el equipo local ni la puerta de enlace.
- **Cambiar contrasena Wi-Fi** es un flujo guiado; no se ejecuta silenciosamente. La contrasena Wi-Fi actual se puede consultar bajo demanda y compartir por QR sin guardarla en disco.
- El bloqueo MAC no es infalible frente a MAC privada. La contrasena Wi-Fi con WPA3/WPA2-AES, WPS desactivado y firmware actualizado es la medida recomendada.
- Las credenciales del router se mantienen solo en memoria del backend local y no se guardan en SQLite.

## Esquema de base de datos SQLite

`SqliteTrustRepository` mantiene seis tablas en `data/scanwifi.db`:
- `known_devices`: inventario autorizado (`mac`, `alias`, `owner`, `expected_category`, `expected_os`, `trusted`, `fingerprint_id`, `identity_id`, `last_ip`, `first_seen`, `last_seen`).
- `device_names`: nombres exactos asignados por el usuario, independientes del estado de confianza y propagados a todas las MAC de una identidad.
- `device_identities`: identidades estables (`identity_id`, `label`, `owner`, timestamps) que agrupan varias MAC.
- `scan_runs`: bitacora historica de auditorias ejecutadas (`scan_id`, timestamps, duracion, subred, totales, autorizados, no reconocidos, sospechosos, intrusos, `network_json` y `report_json`).
- `device_observations`: instantanea JSON completa (`DeviceProfile`) por host y ejecucion, utilizada por `scanwifi inspect` y para reconstruir reportes antiguos.
- `speed_tests`: historial de mediciones de bajada, subida, ping, jitter, ISP, servidor e IP publica.

La base se abre en modo WAL con `busy_timeout` para permitir lecturas del panel mientras se guarda un escaneo.

## Monitoreo continuo (`watch`)

El comando `scanwifi watch --interval 60` ejecuta ciclos periodicos de auditoria en modo rapido, mantiene en memoria las MACs ya alertadas durante la sesion y distingue entre apariciones nuevas (`[NUEVO]`) y dispositivos no autorizados que siguen conectados (`[ACTIVO]`).
