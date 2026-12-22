# Guia de Uso y Referencia CLI

Todos los comandos pueden ejecutarse mediante:
- `.\scanwifi.ps1 <comando>` en PowerShell (desde la carpeta del proyecto).
- `scanwifi.bat <comando>` en CMD (desde la carpeta del proyecto).
- `scanwifi <comando>` con el entorno virtual activado.
- `python -m scanwifi <comando>` usando el interprete del entorno virtual.

## Comandos disponibles

### `scanwifi ui`
Inicia el panel web local **Scan WiFi JoshBen**, compilado en React/TypeScript y servido por FastAPI.

```powershell
.\scanwifi.ps1 ui
.\abrir-panel.bat
.\scanwifi.ps1 ui --port 8766 --no-browser
```

Opciones:
- `--host`: interfaz de escucha (por defecto `127.0.0.1`).
- `--port`, `-p`: puerto local (por defecto `8765`).
- `--no-browser`: no abre el navegador automaticamente.
- `--db`: base de datos SQLite alternativa.

El panel permite escanear, ver evidencia, diagnosticar nombres, vincular identidades multi-MAC, autorizar/bloquear dispositivos, crear linea base, consultar Wi-Fi, ejecutar Speedtest.net, ver historial y exportar reportes.

### Panel: diagnostico de nombres e identidades

En `Dispositivos` abre la ficha de un equipo:

- **Diagnostico de nombres** muestra por protocolo si respondio un nombre real, una respuesta generica descartada (por ejemplo `Android`), nada o un error.
- **Resolver nombres ahora** ejecuta una consulta activa mDNS, SSDP, WS-Discovery, NetBIOS, LLMNR, DNS inverso, SNMP y HTTP para ese equipo y guarda la evidencia.
- Si un telefono cambio su MAC privada, aparece como `NO RECONOCIDO`. En **Vincular a un equipo conocido** elige la identidad del mismo telefono y pulsa **Vincular y autorizar**. El nombre y la autorizacion se comparten entre las MAC vinculadas.
- **Bloquear** sobre una identidad bloquea todas sus MAC y muestra `INTRUSO`; un equipo nuevo sin bloquear nunca se llama intruso automaticamente.

### Panel: validar por presencia

En `Dispositivos` pulsa **Validar por presencia**. El panel monitoriza ICMP/TCP cada 2 segundos. Apaga el Wi-Fi de un equipo desconocido, espera a que cambie a `Desaparecido`, selecciona su IP y guarda su nombre exacto. Esto vincula un dispositivo con una persona/equipo real aunque no publique nombre o use MAC privada.

### Panel: contraseña Wi-Fi y QR

En `Wi-Fi` → **Contraseña Wi-Fi y código QR**:

- **Mostrar contraseña** lee bajo demanda la clave de la red conectada desde Windows (`netsh`) o, como respaldo, desde el router Hitron autenticado (`/1/Device/WiFi/SSIDs`). Se muestra con botón para copiar.
- **Mostrar código QR** genera un QR Wi-Fi local (`WIFI:T:WPA;S:...;P:...;;`) para conectarse escaneando desde el teléfono.
- **Ocultar** limpia la contraseña y el QR de la pantalla.
- La contraseña no se guarda en SQLite, reportes, logs ni archivos temporales; la respuesta usa `no-store`.

### Panel: router, bloqueo y desbloqueo

En `Ajustes → Router y DHCP`:

- Detecta el router con TR-064, el adaptador Hitron/CHITA, Huawei ONT o un panel web genérico (formulario HTML o HTTP Basic/Digest).
- Introduce credenciales locales; se mantienen solo en memoria del backend. **Cerrar sesión** borra credenciales y cookies del servidor.
- Muestra el estado de la sesión: activa/inactiva, método, inicio y último uso. Si el router caduca la sesión, se intenta un único re-login automático.
- En Hitron/CHITA lee `/1/Device/Hosts`, `/1/Device/WiFi/Client` y `/1/Device/WiFi/SSIDs`.
- En Huawei ONT (como HG8145X6-10 con `CfgMode=AMCLARO`) inicia sesión con `GetRandCount.asp` + `login.cgi` y contraseña Base64, con un único intento por acción para no bloquear la cuenta; no expone lista de clientes.
- El panel genérico identifica el formulario de acceso y confirma la sesión; no prueba contraseñas por defecto, no envía credenciales por GET ni a hosts externos, y no inventa una lista de clientes si el router no expone una API compatible. No soporta formularios con cifrado JavaScript propietario; en HTTPS local acepta certificados autofirmados.
- Detecta capacidades reales de bloqueo: control de acceso Wi-Fi (`/1/Device/WiFi/AccessControl`) y pausa de Internet (`/1/Device/Hosts/Pause`).
- Importa una lista JSON/CSV de clientes si el router no tiene API compatible.

En la ficha de un dispositivo:

- **Bloquear en router** aplica un bloqueo real solo si el router está conectado y confirma el cambio por relectura.
- **Desbloquear en router** revierte la regla Wi-Fi o reanuda Internet.
- **Bloquear en inventario** solo marca la MAC localmente; no expulsa al dispositivo de la red.
- Si el router no expone API de bloqueo, usa el panel del router o genera/cambia la contraseña Wi-Fi y crea una nueva línea base.

Nota: el bloqueo por MAC puede evadirse si el dispositivo rota su MAC privada. En ese caso aparecerá como `NO RECONOCIDO` y habrá que bloquear la nueva MAC o vincularla a la identidad correspondiente.

### Panel: calidad de video

En `Video`:

- Pulsa **Iniciar prueba de video**. La prueba dura aproximadamente 13–15 segundos y consume datos reales (en conexiones rápidas puede transferir cientos de MB).
- Mide latencia en reposo, descarga sostenida con 4 flujos, la peor ventana de 1 segundo, latencia bajo carga, subida sostenida y estado Wi-Fi.
- Mientras mide, muestra una animación interactiva con medidor de Mbps en vivo y niveles 360p, 480p, 720p, 1080p, 2K y 4K iluminándose secuencialmente. Es una secuencia visual de sondeo; el resultado real se calcula al finalizar.
- Muestra la **calidad máxima recomendada** y una escalera de 360p a 4K HDR premium con estado `Soportado con margen`, `Soportado`, `Al límite` o `No soportado`.
- Incluye estabilidad 0–100, confianza del resultado, indicador para videollamada/video en vivo, alertas, recomendaciones e historial.
- El resultado es una estimación técnica basada en tráfico HTTP real; no es una certificación de un servicio de streaming concreto. La pérdida de paquetes no se reporta si no se mide con una fuente real.

### Panel: motor de velocidad

En `Ajustes → Motor Speedtest` puedes descargar el CLI oficial de Ookla para Windows x64 aceptando su licencia. El panel lo usa automáticamente y muestra motor, versión, servidor, pérdida de paquetes, latencia bajo carga y datos consumidos. Si no está disponible, usa el motor nativo y lo indica.

### `scanwifi scan`
Ejecuta el descubrimiento completo y muestra la tabla ordenada en consola.

Opciones principales:
- `--subnet`, `-s`: Subred IPv4 en formato CIDR (ej. `192.168.1.0/24`). Si se omite, se detecta automaticamente.
- `--interface`, `-i`: Nombre exacto de la interfaz de red a utilizar.
- `--sort`: Criterio de ordenamiento de la lista:
  - `status` (predeterminado): muestra primero `INTRUSO`, luego `SOSPECHOSO`, `NO RECONOCIDO`, `SIN VALIDAR`, `AUTORIZADO` y `GATEWAY`.
  - `os`: agrupa por sistema operativo (`Android`, `iOS`, `Windows`, `Linux`, `macOS`, `Embebido/RTOS`).
  - `type`: agrupa por categoria (`Telefono`, `Smart TV`, `TV Box/Streaming`, `Impresora`, `PC/Laptop`, etc.).
  - `ip`: orden numerico ascendente de IP.
  - `name`: orden alfabetico por alias o hostname.
- `--fast`, `-f`: Reduce las ventanas de escucha pasiva mDNS/SSDP.
- `--intruders`: Filtra la tabla para mostrar unicamente dispositivos no autorizados o sospechosos.
- `--no-ports`: Desactiva el sondeo de puertos TCP.
- `--export`, `-e`: Exporta el reporte segun extension (`.json`, `.csv` o `.md`).
- `--db`: Ruta alternativa para la base de datos SQLite (por defecto `data/scanwifi.db`).

Ejemplos:

```powershell
.\scanwifi.ps1 scan --sort os
.\scanwifi.ps1 scan --sort type --export auditoria.csv
.\scanwifi.ps1 scan --intruders --fast
```

### `scanwifi baseline`
Realiza un escaneo de la red y permite autorizar dispositivos reales en lote (`--all`) o mediante confirmacion interactiva uno por uno.

```powershell
.\scanwifi.ps1 baseline
.\scanwifi.ps1 baseline --all
```

### `scanwifi trust <IP_O_MAC>`
Registra o actualiza un dispositivo especifico en el inventario de confianza.

Opciones:
- `--alias`, `-a`: Nombre descriptivo (ej. `"Impresora Oficina"`).
- `--owner`, `-o`: Propietario del equipo.
- `--type`: Categoria esperada (`Telefono`, `Smart TV`, `Impresora`, etc.).
- `--os`: Sistema operativo esperado (`Android`, `iOS`, `Windows`, `Linux`, etc.).
- `--block`: Marca la MAC explicitamente como bloqueada/intrusa.

```powershell
.\scanwifi.ps1 trust 192.168.1.40 --alias "TV Sala LG" --owner "Casa"
.\scanwifi.ps1 trust AA:BB:CC:DD:EE:FF --block --alias "Dispositivo Desconocido"
```

### `scanwifi untrust <IP_O_MAC>`
Elimina un dispositivo del inventario persistente y borra su nombre personalizado.

### `scanwifi name <IP_O_MAC> "<NOMBRE>"`
Asigna un nombre exacto persistente, independiente de la autorizacion. Se aplica a los escaneos del panel, `scan`, `inspect` y futuros reportes.

```powershell
.\scanwifi.ps1 name 192.168.1.25 "iPhone de Joshua"
.\scanwifi.ps1 name AA:BB:CC:DD:EE:FF "Impresora Oficina"
```

### `scanwifi list`
Muestra la tabla de todos los dispositivos autorizados o bloqueados almacenados en SQLite.

### `scanwifi inspect <IP_O_MAC>`
Presenta el desglose tecnico completo del ultimo perfil observado (puertos abiertos, huella L7, nota de confianza y pesos de cada senal).

### `scanwifi watch`
Mantiene un bucle de vigilancia continua en la red local e imprime alertas con marca de tiempo cuando aparece un nuevo dispositivo no registrado.

```powershell
.\scanwifi.ps1 watch --interval 60
```

### `scanwifi oui-update`
Descarga el catalogo `manuf` mantenido por Wireshark/IEEE y lo guarda en `data/oui_cache.json` para ampliar la resolucion offline de marcas de tarjetas de red.

## Consideraciones en Windows

- **Sin drivers adicionales:** `scanwifi` funciona de serie sin instalar Npcap ni WinPcap, usando sondeos TCP/ICMP asincronos y la tabla ARP del sistema.
- **Npcap opcional:** Si instalas Npcap (con modo compatible WinPcap) y el extra opcional `pip install -e ".[l2]"`, el proveedor hibrido utilizara paquetes ARP directos de Capa 2 para mayor velocidad.
- **Firewall local:** Algunos equipos Windows con perfil de red "Publica" bloquean ICMP y NetBIOS; cambiar el perfil de tu red domestica a "Privada" mejora la precision del hostname.
