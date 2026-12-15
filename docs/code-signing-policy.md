# Política de firma de código

Free code signing provided by SignPath.io, certificate by SignPath Foundation.

Este proyecto usa firma de código gratuita para proyectos open source ofrecida por [SignPath Foundation](https://signpath.org) a través de [SignPath.io](https://about.signpath.io). El certificado pertenece a SignPath Foundation, que firma los binarios producidos por el flujo de trabajo público de GitHub de este repositorio.

## Alcance de la firma

- Artefacto firmado: instalador de Windows `ScanWiFiJoshBen-Setup-<version>.exe` (Inno Setup), construido por `.github/workflows/release-signpath.yml`.
- El `.msi` y el instalador PWA (`Instalar-ScanWiFi.cmd`) no se firman con este certificado; el `.msi` funciona en equipos con Smart App Control porque lo procesa Windows Installer (`msiexec.exe`) y solo ejecuta binarios firmados.
- La firma se aplica al artefacto final `.exe` como último paso del flujo de release. Ningún archivo firmado se modifica después de la firma.
- No se firman binarios compilados localmente ni artefactos que no provengan de GitHub Actions desde el repositorio público.

## Construcción verificable

El workflow de release:

1. Se ejecuta en runners `windows-latest` alojados por GitHub.
2. Compila el frontend, el runtime PWA y los instaladores desde el código fuente del repositorio.
3. Sube el `.exe` sin firmar como artefacto de GitHub Actions.
4. Envía la solicitud de firma a SignPath.io con el `version` como parámetro.
5. Espera la aprobación manual de un aprobador del proyecto.
6. Descarga el `.exe` firmado, verifica la firma y lo publica en la release de GitHub.

No se usan runners autoalojados ni scripts privados en el proceso de firma.

## Roles del proyecto

| Rol | Miembro | Responsabilidad |
| :--- | :--- | :--- |
| Autores / mantenedores | [@Benchav](https://github.com/Benchav) (propietario del repositorio) | Mantener el código, revisar cambios y preparar releases |
| Revisores | Mantenedores del repositorio | Revisar pull requests de personas externas antes de fusionar |
| Aprobadores | [@Benchav](https://github.com/Benchav) (propietario del repositorio) | Aprobar manualmente cada solicitud de firma en SignPath |

Si el proyecto incorpora más mantenedores, esta tabla y `.github/CODEOWNERS` deben actualizarse antes de solicitar acceso a SignPath. Todos los miembros con acceso al repositorio y a SignPath deben usar autenticación multifactor.

## Requisitos de seguridad

- Todo el código propio del proyecto está bajo licencia MIT (ver [LICENSE](../LICENSE)).
- No se incluye malware, spyware, telemetría oculta ni componentes propietarios.
- La aplicación no envía información a otros sistemas de red salvo cuando el usuario solicita explícitamente una medición o consulta; ver [Política de privacidad](privacy.md).
- Los cambios de personas externas se revisan mediante pull requests.
- Cada release firmada requiere aprobación manual y corresponde a un tag `v<version>` que coincide con `src/scanwifi/__init__.py`.

## Verificación de la firma

En Windows:

```powershell
Get-AuthenticodeSignature .\ScanWiFiJoshBen-Setup-0.7.0.exe |
  Select-Object Status, StatusMessage, @{n='Signer';e={$_.SignerCertificate.Subject}}
```

El resultado esperado es `Status: Valid` y un firmante de `SignPath Foundation`.
