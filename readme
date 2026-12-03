# Enterprise SIEM Deployment & Active Directory Brute-Force Detection (Wazuh + MITRE ATT&CK)

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%20v4.14.11-0078D7?style=for-the-badge&logo=wazuh&logoColor=white)
![Windows Server](https://img.shields.io/badge/Target-Windows%20Server%202022%20DC-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110%20Brute%20Force-red?style=for-the-badge)
![Blue Team](https://img.shields.io/badge/Focus-SOC%20%26%20Detection%20Engineering-10B981?style=for-the-badge)

## Resumen Ejecutivo
Este proyecto documenta el diseño, despliegue, endurecimiento y operación de una arquitectura de monitoreo de seguridad centralizado (**SIEM**) en un entorno corporativo aislado. El caso de uso cubre el ciclo completo de **Purple Team** y **Blue Team**: desde el aprovisionamiento de red y resolución de incidencias en servicios críticos del SIEM, hasta el desarrollo de reglas de correlación personalizadas (**Detection Engineering**) para detectar ataques de fuerza bruta contra **Active Directory (Event ID 4740)** y mapear la telemetría al marco **MITRE ATT&CK (`T1110`)**.

---

## 1. Arquitectura de Red y Segmentación Aislada

El laboratorio se construyó sobre una subred NAT aislada (`10.0.10.0/24`) en VirtualBox con servidor DHCP deshabilitado para garantizar control determinístico del direccionamiento IP y aislamiento del tráfico respecto a la red anfitriona.

| Hostname | Rol en la Infraestructura | Sistema Operativo | IP Privada | Servicios / Puertos Clave |
| :--- | :--- | :--- | :--- | :--- |
| **`wazuh-server`** | Servidor SIEM (Manager, Indexer & Dashboard) | Linux (RHEL/Oracle-based) | `10.0.10.30` | `22/TCP` (SSH), `443/TCP` (Web UI), `1514-1515/TCP` (Agentes) |
| **`WinServer2022-DC`** | Controlador de Dominio (`corp.local`) & DNS | Windows Server 2022 Standard | `10.0.10.10` | Active Directory DS, DNS, SMB/RPC, Wazuh Agent `v4.14.11` |

### Ingeniería de Acceso Seguro (Port Forwarding NAT)
Para administrar el servidor SIEM desde la estación anfitriona sin exponer la subred interna, se configuraron reglas explícitas de redirección de puertos sobre la interfaz loopback (`127.0.0.1`):
* **Administración SSH:** `127.0.0.1:2222` -> `10.0.10.30:22` (`TCP`)
* **Consola Web SIEM:** `127.0.0.1:8443` -> `10.0.10.30:443` (`TCP`)

![Reglas de Reenvío de Puertos NAT](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w2.png)

### Configuración de Direccionamiento Estático y Conectividad
Tras establecer conexión vía SSH (`ssh -p 2222 wazuh-user@127.0.0.1`), se configuró la interfaz `eth0` en `/etc/sysconfig/network-scripts/ifcfg-eth0` apuntando al Controlador de Dominio como servidor DNS primario (`10.0.10.10`):

```ini
DEVICE=eth0
BOOTPROTO=static
ONBOOT=yes
IPADDR=10.0.10.30
NETMASK=255.255.255.0
GATEWAY=10.0.10.1
DNS1=10.0.10.10
DNS2=8.8.8.8
```

![Configuración IP Estática por SSH](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w3.png)

Se validó la asignación de capa 3 en `eth0` (`10.0.10.30/24`) y la conectividad ICMP bidireccional hacia el Controlador de Dominio (`10.0.10.10`) con **0 % de pérdida de paquetes**:

![Verificación de Conectividad ICMP](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w1.png)

---

## 2. Diagnóstico y Recuperación de Servicios del Stack SIEM

Durante la verificación inicial posterior al reinicio de red, se auditó el estado de los tres demonios principales de Wazuh mediante `systemctl is-active`, detectando que `wazuh-manager` se encontraba en estado `failed` mientras `wazuh-indexer` y `wazuh-dashboard` operaban activos:

![Diagnóstico Inicial de Servicios Wazuh](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w4.png)

Se ejecutó el reinicio controlado del motor de análisis (`sudo systemctl restart wazuh-manager`), restableciendo el estado **`active`** en la totalidad de los componentes del stack SIEM:

![Recuperación y Estado Activo de Servicios](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w5.png)

Una vez operativos los servicios, se accedió a la interfaz web (`https://localhost:8443`) confirmando la disponibilidad de los módulos de *Endpoint Security* y *Threat Intelligence*, listo para el enrolamiento de endpoints:

![Wazuh Dashboard Overview Inicial](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w6.png)

---

## 3. Despliegue e Integración del Agente en Windows Server 2022

Desde el asistente de despliegue de Wazuh Dashboard se generó el comando de aprovisionamiento para arquitectura Windows, vinculando el agente al servidor `10.0.10.30` bajo el identificador `WinServer2022-DC`:

![Comando de Despliegue del Agente](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w7.png)

En una consola **PowerShell con privilegios de Administrador** dentro de `WinServer2022-DC`, se ejecutó la descarga e instalación silenciosa del paquete MSI (`v4.14.11`) y se inició el servicio `WazuhSvc`:

```powershell
Invoke-WebRequest -Uri [https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi](https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi) -OutFile $env:tmp\wazuh-agent; msiexec.exe /i $env:tmp\wazuh-agent /q WAZUH_MANAGER='10.0.10.30' WAZUH_AGENT_NAME='WinServer2022-DC'
NET START WazuhSvc
```

![Instalación e Inicio de Servicio en PowerShell](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w8.png)

El registro se completó exitosamente: el panel **Endpoints -> Summary** refleja al agente `001` (`WinServer2022-DC`, IP `10.0.10.10`, *Microsoft Windows Server 2022 Standard Evaluation*) en estado **`active`** enviando telemetría en tiempo real:

![Agente WinServer2022-DC Activo en SIEM](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w9.png)

---

## 4. Ingeniería de Detección (Custom XML Rule)

Los bloqueos de cuenta en Active Directory generan el **Event ID 4740** dentro del registro de seguridad de Windows. Para evitar que este indicador pase desapercibido entre eventos informativos de baja prioridad, se desarrolló una regla personalizada (`ID 100100`) en `/var/ossec/etc/rules/local_rules.xml`:

* **Herencia de regla base:** `<if_sid>60115</if_sid>` (decodificador de eventos de seguridad de Windows).
* **Filtro estricto de evento:** `<field name="win.system.eventID">^4740$</field>`.
* **Escalado de criticidad:** `level="12"` (*High Severity*).
* **Inteligencia de amenazas:** Etiquetado directo con **MITRE ATT&CK `T1110`** (*Brute Force*).

```xml
<group name="windows,active_directory,brute_force,">
  <rule id="100100" level="12">
    <if_sid>60115</if_sid>
    <field name="win.system.eventID">^4740$</field>
    <description>Active Directory: Cuenta bloqueada por fuerza bruta (Event ID 4740)</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
```

La regla fue validada sintácticamente con `/var/ossec/bin/wazuh-analysisd -t` sin advertencias ni duplicados antes de recargar el motor de correlación:

![Regla Personalizada Validada en local_rules.xml](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w10.png)

---

## 5. Simulación Purple Team: Hardening y Ataque de Fuerza Bruta

### 5.1 Controles Preventivos (Hardening en Dominio)
Se configuró una política de umbral de bloqueo de cuenta tras **3 intentos fallidos** de autenticación en el Controlador de Dominio:

```powershell
net accounts /lockoutthreshold:3
```

### 5.2 Ejecución del Vector de Ataque
Se simularon múltiples intentos de autenticación SMB/IPC$ con credenciales inválidas contra la cuenta estándar del dominio `CORP\jperez`:

```powershell
net use \\127.0.0.1\IPC$ /user:CORP\jperez 123
net user jperez
```

Al superar el umbral configurado, Active Directory bloqueó automáticamente la cuenta (`Cuenta activa: Bloqueado`) e inyectó el **Event ID 4740** en el canal `Security`:

![Evidencia de Bloqueo de Cuenta en PowerShell](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w11.png)

---

## 6. Detección en Threat Hunting y Análisis Forense (JSON)

En segundos, el agente `WinServer2022-DC` reenvió el evento al SIEM, activando la alerta crítica en el módulo **Threat Hunting** (`1 - Level 12 or above alerts` y clasificación `Brute Force`):

![Dashboard Threat Hunting con Alerta Nivel 12](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w12.png)

En la vista de eventos (`Events`), se confirmó el disparo de la regla **`100100`** con severidad **`12`** y descripción personalizada:

![Tabla de Eventos con Regla 100100](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w13.png)

### Inspección Forense del Documento (`Document Details`)
Al auditar los campos parseados del evento indexado, se extrajeron los siguientes indicadores técnicos para el reporte de incidente:

* **Endpoint / Host:** `WinServer2022-DC` (`10.0.10.10` / `WIN-83NNJLD6VDG.corp.local`)
* **Canal y Evento Nativo:** `Security` | `data.win.system.eventID: 4740` (Record ID `7934`)
* **Cuenta Objetivo Comprometida:** `data.win.eventdata.targetUserName: jperez` (Dominio `CORP`)
* **Correlación SIEM:** `rule.id: 100100` | `rule.level: 12` | `rule.groups: windows, active_directory, brute_force`
* **Marco MITRE ATT&CK:**
  * **Táctica:** `Credential Access`
  * **Técnica:** `Brute Force` (`T1110`)

![Document Details - Telemetría Windows Event 4740](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w14.png)

![Document Details - Correlación Regla 100100 y MITRE T1110](https://raw.githubusercontent.com/carlosjosebeltrecasilla-creator/wazuh-ad-bruteforce-detection/main/wazuh/w15.png)

---

## 7. Respuesta a Incidentes (Ciclo NIST SP 800-61)

1. **Detección y Análisis:** La correlación de la regla `100100` permitió aislar un ataque dirigido contra una única cuenta (`jperez`), diferenciándolo de un ataque horizontal (*Password Spraying*).
2. **Contención:** La política de bloqueo automático de Active Directory detuvo de inmediato los intentos de autenticación adicionales sin intervención manual.
3. **Erradicación y Recuperación:** Tras confirmar que se trataba de un ejercicio controlado y verificar la ausencia de compromisos laterales, se restableció el acceso del usuario mediante PowerShell:

```powershell
Unlock-ADAccount -Identity jperez
```

---

## Competencias Técnicas Aplicadas
* **SIEM Operations & Troubleshooting:** Despliegue de Wazuh (Manager, Indexer, Dashboard), diagnóstico de servicios en Linux (`systemd`) y gestión de agentes Windows.
* **Detection Engineering:** Desarrollo y validación de reglas XML personalizadas en `local_rules.xml`, manejo de herencia de SIDs y mapeo táctico con **MITRE ATT&CK (`T1110`)**.
* **Windows & Active Directory Security:** Configuración de políticas de bloqueo de cuentas, análisis de telemetría de seguridad (`Event ID 4740`) y remediación en AD DS.
* **Networking & Virtualization:** Segmentación de subredes aisladas (`10.0.10.0/24`), direccionamiento estático y reglas de Port Forwarding NAT.
