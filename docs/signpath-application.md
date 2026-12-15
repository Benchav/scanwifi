# Solicitud de firma gratuita en SignPath Foundation

Esta guía prepara la aplicación del proyecto a [SignPath Foundation](https://signpath.org/apply) para firmar el instalador `.exe` de Windows con un certificado reconocido por Smart App Control.

> **Aviso:** SignPath revisa cada proyecto y puede rechazarlo. Sus condiciones excluyen herramientas de seguridad que escanean redes o puertos. Scan WiFi JoshBen es una consola de administración de red local, sin explotación de vulnerabilidades; aun así, la aprobación no está garantizada.

## 1. Requisitos previos en GitHub

SignPath exige un repositorio público con build reproducible desde CI.

- [x] El repositorio `Benchav/scanwifi` es **público** en GitHub.
- [ ] No debe haber secretos, credenciales ni archivos temporales sensibles en el historial.
- [x] `LICENSE` (MIT) está en la raíz y visible.
- [x] Los cambios están confirmados y subidos a la rama principal.
- [x] Existe la release/tag versionado `v0.7.0` para solicitar la firma.
- [x] GitHub Actions compila correctamente en `main` y en el tag `v0.7.0` (`Build Windows EXE` y `Release and SignPath (Open Source)`).
- [ ] Activar MFA en GitHub.
- [ ] Configurar protección de rama para `main` (pull request + revisión) y activar MFA en todos los mantenedores.
- [ ] Instalar la [SignPath GitHub App](https://github.com/apps/signpath) en el repositorio cuando SignPath lo indique.

## 2. Contenido ya preparado en el repositorio

| Archivo | Propósito |
| :--- | :--- |
| `LICENSE` | Licencia MIT del proyecto |
| `docs/code-signing-policy.md` | Política de firma con la frase obligatoria de SignPath Foundation y roles del proyecto |
| `docs/privacy.md` | Política de privacidad y detalle de comunicaciones de red |
| `signpath/ScanWiFiJoshBen-Setup.artifact-configuration.xml` | Configuración de artefacto para firmar el `.exe` con restricciones de metadatos y parámetro `version` |
| `.github/workflows/release-signpath.yml` | Workflow de release que compila, sube el `.exe` sin firmar, solicita la firma, verifica la firma y publica la release |
| `.github/CODEOWNERS` | Propiedad del código para revisión de PR |

Los metadatos que exige la configuración coinciden con el `.exe` de Inno Setup:

```text
ProductName:       Scan WiFi JoshBen
CompanyName:       Scan WiFi JoshBen
ProductVersion:    0.7.0
FileVersion:       0.7.0
OriginalFilename:  ScanWiFiJoshBen-Setup-0.7.0.exe
LegalCopyright:    Scan WiFi JoshBen
```

## 3. Aplicar a SignPath Foundation

1. Entrar en https://signpath.org/apply y completar la solicitud con:
   - proyecto: **Scan WiFi JoshBen**;
   - repositorio: `https://github.com/Benchav/scanwifi`;
   - licencia: MIT;
   - sistema de build: GitHub Actions (`windows-latest`);
   - artefacto: instalador Windows `ScanWiFiJoshBen-Setup-<version>.exe`;
   - política de privacidad: enlace a `docs/privacy.md` en el repositorio público;
   - política de firma: enlace a `docs/code-signing-policy.md`;
   - mantenedores/aprobadores: `@Benchav` (actualizar si se añaden más);
   - descripción: consola local de administración de red para inventario de dispositivos, diagnóstico Wi-Fi, medición de velocidad y calidad de video; sin explotación de vulnerabilidades, sin telemetría, sin cuentas.
2. Explicar explícitamente en la solicitud:
   - que la app solo realiza peticiones externas ante acciones explícitas del usuario (IP pública, Speedtest, video, OUI);
   - que el escaneo de puertos es diagnóstico de servicios en la red local propia y no busca vulnerabilidades ni explota sistemas;
   - que incluye desinstalador y no modifica el sistema sin consentimiento.
3. Si SignPath pide cambios en el alcance o en el texto de privacidad, ajustarlos antes de insistir.

## 4. Configuración en SignPath tras la aprobación

En la organización/proyecto de SignPath:

1. Vincular el sistema de build confiable **GitHub.com**.
2. Crear el proyecto `scanwifi` (o el slug que asigne SignPath) y la política de firma de código abierto.
3. Crear una **Artifact Configuration** con el contenido de `signpath/ScanWiFiJoshBen-Setup.artifact-configuration.xml` y asignarle un slug, por ejemplo `scanwifi-exe`.
4. Anotar:
   - `organization-id`;
   - `project-slug`;
   - `signing-policy-slug`;
   - `artifact-configuration-slug`.
5. Generar un **API Token** para un usuario con permiso de envío de solicitudes de firma.

## 5. Configuración en GitHub

En el repositorio, crear:

**Secrets** (`Settings → Secrets and variables → Actions → Secrets`):

```text
SIGNPATH_API_TOKEN
```

**Variables** (`Settings → Secrets and variables → Actions → Variables`):

```text
SIGNPATH_ORGANIZATION_ID
SIGNPATH_PROJECT_SLUG
SIGNPATH_SIGNING_POLICY_SLUG
SIGNPATH_ARTIFACT_CONFIGURATION_SLUG
```

Si las variables no están configuradas, el workflow compila y sube los instaladores sin firmar, pero no solicita firma ni publica release.

## 6. Flujo de release firmada

1. Actualizar la versión en `src/scanwifi/__init__.py`, `pyproject.toml`, `frontend/package.json`, `frontend/package-lock.json` y metadatos de empaquetado; ejecutar tests.
2. Crear y subir un tag que coincida exactamente con la versión:
   ```powershell
   git tag v0.7.0
   git push origin v0.7.0
   ```
3. El workflow `.github/workflows/release-signpath.yml`:
   - ejecuta tests y typecheck;
   - compila `.exe` y `.msi` sin firmar;
   - sube el `.exe` como artefacto de GitHub;
   - envía la solicitud a SignPath con `version`;
   - espera la aprobación manual en SignPath (hasta 1 hora);
   - descarga el `.exe` firmado, verifica la firma y lo publica en la release de GitHub junto con el checksum SHA-256.
4. En SignPath, el aprobador debe revisar la solicitud y aprobarla.
5. Verificar el resultado:
   ```powershell
   Get-AuthenticodeSignature .\ScanWiFiJoshBen-Setup-0.7.0.exe
   # Status: Valid, firmante: SignPath Foundation
   ```
6. Probar el `.exe` firmado en un Windows 11 con Smart App Control activo.

## 7. Reglas que no se deben romper

- No modificar el `.exe` después de firmado (ni recursos, ni versión, ni recompresión).
- No firmar builds locales; SignPath verifica que el artefacto salga del workflow público.
- Mantener la misma versión en el tag, el workflow y los metadatos del `.exe`.
- Cada release necesita aprobación manual.
- No subir secretos ni claves al repositorio.

## 8. Si rechazan la solicitud

Si SignPath rechaza el proyecto por ser una herramienta de red/seguridad:

- usar `instaladorwindows/msi/ScanWiFiJoshBen-Setup-0.7.0.msi` para equipos con Smart App Control;
- o financiar un certificado OV/EV o Azure Artifact Signing (de pago);
- no usar certificados autofirmados ni intentar saltar Smart App Control.
