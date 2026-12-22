# Política de privacidad

Última actualización: 2026-12-15

Scan WiFi JoshBen es una aplicación local para auditar la red doméstica o de oficina en la que está conectado el equipo. No es un servicio en la nube, no tiene cuentas de usuario ni telemetría.

## Resumen

- **No recopilamos ni enviamos datos a servidores del proyecto.** No existe backend remoto, analítica, publicidad ni rastreo.
- Todos los datos del inventario, historial y mediciones se guardan en el equipo del usuario.
- La aplicación no transfiere información a otros sistemas de red salvo cuando el usuario solicita explícitamente una acción que requiere Internet o el router local.
- Las credenciales del router y la contraseña Wi-Fi nunca se guardan en disco.
- This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. (La apertura normal del panel no realiza peticiones externas; las consultas a Internet solo ocurren en acciones explícitas descritas abajo.)

## Datos almacenados localmente

En Windows, la instalación PWA guarda la base SQLite y archivos auxiliares en:

```text
%LOCALAPPDATA%\ScanWiFiJoshBen\
  data\scanwifi.db
  data\exports\
  data\oui_cache.json
  logs\app.log
```

La base puede contener:

- direcciones IP y MAC, fabricante, hostname, alias y notas de confianza de dispositivos de la red local;
- evidencia técnica (servicios, puertos, protocolos, señales mDNS/SSDP/WSD/NetBIOS/LLMNR/SNMP);
- resultados e historial de escaneos, tests de velocidad y pruebas de calidad de video;
- configuración local de línea base e identidades multi-MAC.

Las credenciales del router y las cookies de sesión se mantienen únicamente en memoria del servidor local mientras la app está abierta; al cerrar sesión o salir se descartan y no se escriben en SQLite, reportes ni registros. La contraseña Wi-Fi se solicita bajo demanda, se devuelve con cabeceras `no-store` y no se persiste.

El usuario puede eliminar estos datos desinstalando y borrando manualmente `%LOCALAPPDATA%\ScanWiFiJoshBen` o usando el desinstalador de la ruta PWA con la opción de borrar datos.

## Comunicaciones de red

### Red local (LAN)

El escaneo solicitado por el usuario envía sondeos únicamente a la subred privada local:

- ARP/NDP y ICMP/TCP dentro de la subred privada;
- mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, DNS inverso y SNMP dentro de la red local;
- consulta de puertos y banners de servicios en equipos de la misma subred;
- lectura de la interfaz Wi-Fi local mediante `netsh` en Windows y consulta al router local cuando el usuario lo configura.

### Acciones explícitas que usan Internet

Estas acciones solo ocurren cuando el usuario las inicia:

- **Consultar IP pública** (botón en la tarjeta de red): consulta el servicio de configuración de Speedtest.net/Ookla para obtener IP pública y proveedor.
- **Test de velocidad**: envía tráfico de medición a servidores de Speedtest.net/Ookla y puede descargar el CLI oficial de Ookla desde la fuente oficial si el usuario acepta la licencia.
- **Prueba de calidad de video**: genera tráfico HTTP real contra un servidor cercano de Speedtest.net durante unos segundos y consume datos.
- **Actualizar catálogo OUI**: descarga el catálogo de fabricantes desde `wireshark.org`.
- **Router**: conexión únicamente a la dirección local/privada configurada por el usuario; el login genérico no envía credenciales a hosts externos.

El equipo del usuario puede aparecer con su IP pública ante esos servicios de terceros, igual que al visitar cualquier sitio web. Esos servicios se rigen por sus propias políticas de privacidad (Speedtest.net/Ookla y Wireshark). La aplicación no envía esos datos al autor del proyecto.

La apertura normal del panel, el escaneo de la red local, el historial y la consulta Wi-Fi no realizan consultas automáticas a Internet.

## Permisos

- **Red local:** la app solicita consentimiento antes de iniciar escaneos.
- **Wi-Fi y ubicación de Windows:** Windows puede requerir el permiso de ubicación para listar redes cercanas.
- **Notificaciones:** opcionales, solo para avisar al terminar un escaneo.
- **Almacenamiento persistente de la PWA:** opcional, para conservar la caché de la interfaz.

## Seguridad

- El servidor local escucha solo en `127.0.0.1` por defecto.
- La caché de la PWA solo guarda el shell de la interfaz; no cachea respuestas `/api`.
- El login del router solo usa las credenciales introducidas por el usuario, por POST al mismo host local, sin contraseñas por defecto ni fuerza bruta; las cookies de sesión viven solo en memoria.
- El bloqueo/desbloqueo de dispositivos en el router requiere confirmación explícita y relectura del estado.

## Contacto

Las dudas o reportes de privacidad pueden abrirse como issue en el repositorio público del proyecto.
