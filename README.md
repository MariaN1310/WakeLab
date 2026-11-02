<div align="center">
  <img src="assets/icons/web-app-manifest-192x192.png" alt="WakeLab" width="120"><br><br>
  <h1>WakeLab</h1>
  <p><strong>Dashboard para homelab</strong> — monitoreo, Wake-on-LAN y control de servidores desde una sola interfaz.</p>

  ![Docker](https://img.shields.io/badge/docker-ghcr.io-blue?logo=docker)
  ![PHP](https://img.shields.io/badge/php-8.3-777bb4?logo=php)
  ![SQLite](https://img.shields.io/badge/sqlite-3-003b57?logo=sqlite)
  ![License](https://img.shields.io/badge/license-AGPL--3.0-green)
</div>

---

WakeLab es un panel de control para tu homelab: una sola interfaz desde donde ver el estado de todos tus servidores y VMs en tiempo real, prenderlos y apagarlos remotamente (manual o programado), y enterarte apenas algo cambia. Se encarga de los detalles molestos por vos — no apaga un servidor si alguien lo está usando, lo despierta solo con que accedas a un servicio suyo, y lo vuelve a prender si se cortó la luz. Pensado para Proxmox, TrueNAS, OMV, Linux y Windows, auto-hosteado por completo en tu propia red: sin nube, sin servicios de terceros, un solo container con todo guardado en un archivo SQLite.

> **Estado del proyecto:** uso personal, probado en mi propio homelab. Funciona bien en mi uso diario, pero es un proyecto de una sola persona — puede haber bugs o casos que no cubrí. Si encontrás algo raro, abrí un issue.

## Capturas

<p align="center">
  <a href="docs/screenshots/1.png"><img src="docs/screenshots/1.png" width="95%" alt="Dashboard principal"></a>
</p>
<p align="center"><em>Dashboard — estado de todos los servidores en tiempo real, modo oscuro</em></p>

<table align="center">
  <tr>
    <td width="50%">
      <a href="docs/screenshots/2.png"><img src="docs/screenshots/2.png" width="100%" alt="Dashboard, modo claro"></a>
      <p align="center"><em>Modo claro</em></p>
    </td>
    <td width="50%">
      <a href="docs/screenshots/3.png"><img src="docs/screenshots/3.png" width="100%" alt="Detalle de un servidor Proxmox"></a>
      <p align="center"><em>Detalle de host — VMs/LXCs, schedules, shutdown guard</em></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <a href="docs/screenshots/4.png"><img src="docs/screenshots/4.png" width="100%" alt="Programación de encendido y apagado"></a>
      <p align="center"><em>Programar encendido / apagado por horario</em></p>
    </td>
    <td width="50%">
      <a href="docs/screenshots/5.png"><img src="docs/screenshots/5.png" width="100%" alt="Configuración de notificaciones"></a>
      <p align="center"><em>Notificaciones — qué avisar y por qué canal</em></p>
    </td>
  </tr>
</table>

## Características

**Monitoreo**
- Proxmox VE, Proxmox Backup Server, TrueNAS, OpenMediaVault, Linux y Windows (genérico por SSH)
- Estado, CPU, RAM, disco y uptime en tiempo real por servidor
- VMs y LXCs de Proxmox, pools/discos/apps de TrueNAS, datastores y tareas de backup de PBS
- Historial de eventos y logs por servidor

**Encendido y apagado**
- Wake-on-LAN desde el dashboard
- Apagado remoto por SSH (Linux/Windows) o API (Proxmox), con fallback automático entre ambos
- Control individual de VMs y LXCs (start/shutdown/reboot)
- Programación de encendido/apagado por horario y día de la semana, para hosts y para guests
- Dependencias de encendido entre servidores — bootear automáticamente el host del que depende otro antes de encenderlo
- Apagado automático por inactividad (idle shutdown), con detección configurable por SSH, SMB, uso de CPU, Jellyfin, qBittorrent o backups de PBS en curso

**Shutdown Guards**
- Antes de un apagado programado, verifica que no haya sesiones SSH/SMB activas, reproducción en Jellyfin, descargas en qBittorrent, ni backups de PBS/TrueNAS en curso
- Si detecta actividad, pospone el apagado y reintenta con un intervalo y límite configurables

**Wake Proxy**
- Despertá un servicio con solo acceder a su dominio desde el navegador — página de espera mientras el host bootea y el servicio queda disponible
- Pensado para correr detrás de un reverse proxy (nginx/NPM) con token de autenticación, filtro de bots y restricción a IPs locales

**UPS / NUT**
- Integración por webhook con NUT — corte de luz, batería baja y restablecimiento de energía
- Apagado ordenado por prioridad entre servidores cuando se agota el tiempo en batería
- Wake-on-LAN automático de los servidores que se apagaron por el corte, una vez vuelve la luz

**Notificaciones**
- Telegram (con bot interactivo: consultar estado, despertar o apagar servidores por chat), email (SMTP) y push del navegador
- Mensajes mejorados con IA (OpenAI o Anthropic) opcional
- Snooze global y toggle de notificaciones por servidor y por tipo de evento

**Rack / modo kiosco**
- Vista tipo "rack" pensada para una pantalla fija, con acceso por token sin necesidad de login

**Backup y seguridad**
- Exportar/importar toda la configuración (servidores, schedules, credenciales) como JSON, opcionalmente cifrado con contraseña
- Contraseñas SSH y tokens de API cifrados en la base de datos (AES-256-GCM)
- Autenticación con sesiones seguras y protección CSRF
- Generación y despliegue automático de claves SSH (ed25519) a cada servidor agregado

## Instalación

```yaml
services:
  wakelab:
    image: ghcr.io/marian1310/wakelab:latest
    container_name: wakelab
    restart: unless-stopped
    ports:
      - "${WEB_PORT:-8472}:80"
    environment:
      TZ: ${TZ:-UTC}
      WEB_PORT: ${WEB_PORT:-8472}
      WAKELAB_SECRET: ${WAKELAB_SECRET}
    volumes:
      - ./wakelab-data:/var/www/data
      - ./wakelab-ssh:/var/www/.ssh
```

No hace falta un container de base de datos — todo vive en un único archivo SQLite dentro de `./wakelab-data`. Esa carpeta y `./wakelab-ssh` son lo único que necesitás respaldar para tener todo tu WakeLab (servidores, schedules, credenciales, claves SSH).

### Portainer

1. **Stacks → Add stack**, pegá el compose de arriba
2. Completá `WAKELAB_SECRET` (ver más abajo) y el resto de las variables que quieras cambiar
3. **Deploy the stack**

Entrá a `http://IP:8472` y creá tu cuenta en el primer acceso — ese primer usuario que crees queda como admin único.

## Variables de entorno

| Variable | Descripción | Default |
|---|---|---|
| `WEB_PORT` | Puerto del dashboard | `8472` |
| `WAKELAB_SECRET` | Clave para cifrar contraseñas SSH y tokens de API antes de guardarlos en la DB. Generala una vez con `openssl rand -hex 32` y no la cambies después — si la perdés o la cambiás, esos datos guardados quedan ilegibles. **Si no la seteás, se guardan en texto plano.** | — |
| `TZ` | Zona horaria del container (afecta los horarios de los schedules) | `UTC` |

## SSH

Al primer arranque WakeLab genera automáticamente un par de claves SSH (ed25519) en `./wakelab-ssh`. Al agregar un servidor Linux con usuario y contraseña, WakeLab copia esa clave pública al servidor automáticamente — de ahí en adelante se conecta sin pedir contraseña. Para Windows hay que copiarla a mano (WakeLab te muestra el comando exacto de PowerShell al agregar el servidor).

```bash
# Ver la clave pública generada
docker logs wakelab | grep -A1 "SSH key generada"
```

## Mantenimiento

### Olvidé mi contraseña

Si tenés el SMTP configurado (Settings → Email), usá "¿Olvidaste tu contraseña?" en la pantalla de login — te llega un link para resetearla, válido por una hora.

Si no tenés SMTP configurado o no podés acceder a ese email, reseteala directamente desde la consola del container:

```bash
docker exec -it wakelab php /var/www/html/WakeLab/php/reset-cli.php 'nueva-contraseña'
```

(mínimo 8 caracteres; esto cambia la contraseña del único usuario admin que existe)

### Empezar de cero

Si querés borrar todo (servidores, schedules, notificaciones, tu usuario) y volver a la pantalla de "crear cuenta" como si fuera una instalación nueva, borrá el archivo de base de datos y reiniciá el container:

```bash
docker compose stop wakelab
rm ./wakelab-data/wakelab.db*   # borra el .db y los archivos -wal/-shm del modo WAL
docker compose start wakelab
```

Esto es irreversible — si querés conservar algo, exportá la configuración antes desde Settings → Backup.

## En desarrollo

- **Wake-on-SMB** — detectar accesos a shares SMB de servidores apagados y despertarlos automáticamente antes de que el cliente reciba un error. *Por ahora es solo una idea, todavía no está en desarrollo activo.*
- **Apagado ordenado por dependencias** — hoy las dependencias entre servidores solo encienden automáticamente el host necesario antes de bootear otro; falta la contraparte al apagar (apagar en el orden correcto sin dejar servicios colgados)
- Mejoras generales de código y corrección de errores
