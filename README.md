# fortaleza-blackarch

> **BlackArch Linux blindado — automatizado, con criterio propio, para cualquiera.**  
> Un comando instala una plataforma completa de investigación de seguridad con cifrado, anonimato y aislamiento forense integrados desde el principio.

[![Versión](https://img.shields.io/badge/versión-1.0.0-blue)](CHANGELOG.md)
[![Licencia](https://img.shields.io/badge/licencia-MIT-green)](LICENSE)
[![Plataforma](https://img.shields.io/badge/plataforma-BlackArch%20%2F%20Arch%20Linux-black)](https://blackarch.org)
[![ShellCheck](https://img.shields.io/badge/shellcheck-pasando-brightgreen)](scripts/)

---

## ⚠️ Aviso Legal

**Exclusivamente para investigación de seguridad autorizada, competiciones CTF y estudio académico.**  
Utiliza este proyecto únicamente en sistemas que sean de tu propiedad o para los que dispongas de autorización escrita y explícita.  
El acceso no autorizado a sistemas informáticos es un delito en todas las jurisdicciones.

---

## ¿Qué es esto?

Una instalación por defecto de BlackArch deja artefactos forenses en **dos estados: en vivo (RAM) y en reposo (disco)** — URLs, direcciones IP, historial de comandos y contraseñas son recuperables por un analista forense. Este proyecto cierra esas brechas de forma automática.

**Qué obtienes:**
- Kernel `linux-hardened` con parches orientados a seguridad
- Cifrado de disco completo con LUKS2 (AES-XTS-512 / Argon2id)
- Todo el tráfico enrutado por Tor de forma transparente — sin configuración adicional
- Dirección MAC aleatorizada en cada conexión y cada arranque
- Cuatro entornos de red aislados (OSINT / pentesting / malware / forense)
- Capa anti-forense que se aproxima a la resistencia en reposo de Tails
- Registro de cadena de custodia para recogida de evidencias
- Cadena de arranque seguro con sellado de clave LUKS2 mediante TPM2

**Compatible con:** cualquier máquina x86_64 con UEFI. Detecta el hardware automáticamente.

---

## Inicio rápido

```bash
# 1. Arranca desde la ISO oficial de BlackArch
#    Descarga: https://blackarch.org/downloads.html
#    Verifica la firma GPG antes de grabar en USB:
gpg --keyserver hkp://keyserver.ubuntu.com \
    --recv-key 4345771566D76038C7FEB43208B0AB307D1EB2C2

# 2. Una vez arrancado, clona el repositorio
pacman -S git
git clone https://github.com/blank-0x/fortaleza-blackarch.git
cd fortaleza-blackarch

# 3. Verifica la integridad de los scripts (siempre antes de ejecutar nada)
make verificar

# 4. Instala (detecta tu hardware automáticamente)
sudo make instalar

# 5. Tras el primer arranque — aplica todo el blindaje
sudo make blindar
sudo make anti-forense
sudo make netns

# 6. Opcional pero muy recomendable — cierra el vector de ataque Evil Maid
sudo make arranque-seguro
```

---

## Por qué existe cada capa

### Cifrado completo de disco con LUKS2
**Qué hace:** Cifra todo el disco. Sin tu contraseña, los datos son ilegibles aunque alguien tenga acceso físico al hardware.  
**Por qué AES-XTS-512:** El modo XTS está diseñado específicamente para cifrado de disco. Con 512 bits de clave obtienes 256 bits AES + 256 bits de clave de ajuste.  
**Por qué Argon2id:** Derivación de clave con uso intensivo de memoria. Un ataque de fuerza bruta necesita cantidades masivas de RAM por intento — hace los ataques exponencialmente más lentos.  
**Relevancia CCNA/Security+:** Dominio 3.2 — Implementaciones criptográficas

### Kernel linux-hardened
**Qué hace:** Un kernel parcheado con configuración de seguridad más estricta que el kernel estándar.  
**Por qué:** ASLR mejorado, restricciones adicionales en ptrace, asignador de memoria endurecido y mitigaciones adicionales para vulnerabilidades a nivel de CPU.  
**Parámetros clave de arranque:**
```bash
pti=on        # Aislamiento de tabla de páginas — mitigación de Meltdown
slab_nomerge  # Evita la fusión de cachés slab (mitigación de exploits en heap)
vsyscall=none # Elimina la página vsyscall heredada (fuente de gadgets ROP)
debugfs=off   # Deshabilita la interfaz de depuración del kernel
oops=panic    # El sistema entra en pánico ante un oops — corta cadenas de exploit
tsx=off       # Deshabilita TSX — mitigación de vulnerabilidad TAA
```

### Proxy transparente Tor
**Qué hace:** Todo el tráfico TCP y DNS se enruta silenciosamente por la red Tor a nivel de kernel. Las aplicaciones no necesitan configuración — funciona solo.  
**Por qué:** Tu dirección IP real nunca llega a internet. Las consultas DNS no se filtran a tu ISP.  
**Cómo funciona:** Las reglas NAT de iptables redirigen todas las conexiones salientes al puerto de proxy transparente de Tor antes de que abandonen la máquina.  
**Importante:** Tor protege tu IP, no tu comportamiento. Usa siempre HTTPS. Para navegar, usa Tor Browser.

### Aleatorización de dirección MAC
**Qué hace:** Tu dirección MAC hardware se sustituye por una aleatoria en cada conexión y cada arranque.  
**Por qué:** Las MACs son identificadores hardware que persisten entre cambios de IP. Los registros de red, servidores DHCP y puntos de acceso las almacenan. Aleatorizarla elimina este vector de rastreo.

### Aislamiento mediante namespaces de red
**Qué hace:** Cuatro entornos de red completamente separados, cada uno con su propia pila de red.  
**Por qué:** El malware que se está analizando nunca debe compartir red con una investigación OSINT. Los callbacks a un C2 de un sample podrían comprometer tu anonimato en Tor si no están aislados.

| Namespace | Uso | Red |
|-----------|-----|-----|
| `ns-tor` | OSINT, reconocimiento | Todo el tráfico por Tor, validado |
| `ns-pentest` | Pruebas activas | Directa — solo objetivos autorizados |
| `ns-airgap` | Análisis de malware | Cero — solo loopback |
| `ns-forensic` | Análisis de evidencias | Ninguna + registro de cadena de custodia |

### Capa anti-forense
**Qué hace:** Eliminación sistemática de artefactos que BlackArch normalmente retiene.  
**Por qué:** La investigación demuestra que BlackArch retiene URLs, IPs, historial de comandos y contraseñas tanto en RAM como en disco. Esta capa ataca cada vector.

| Artefacto | Ubicación | Solución |
|-----------|-----------|----------|
| Historial de comandos | RAM + disco | `HISTFILE=/dev/null` a nivel de sistema |
| Volcados de núcleo | RAM | Deshabilitados (`\|/bin/false`) |
| Registros del sistema | Disco | Journal en RAM volátil — borrado al apagar |
| Caché del navegador | Disco | Servicio de borrado al apagar |
| Marcas de tiempo de acceso | Disco | Montajes con `noatime` |
| Lista de archivos recientes | Disco | `recently-used.xbel → /dev/null` |

### Cadena de arranque seguro
**Qué hace:** Verificación criptográfica de cada componente que se carga antes del sistema operativo.  
**Por qué importa:** LUKS2 por sí solo no protege contra un ataque "Evil Maid" — alguien con acceso físico puede sustituir tu gestor de arranque por uno que capture tu contraseña. Secure Boot impide cargar gestores no firmados.  
**Sellado de clave con TPM:** Tu clave de descifrado LUKS2 queda sellada a los valores PCR del TPM. Si GRUB es manipulado, los PCR cambian, el TPM rechaza liberar la clave y el disco permanece cifrado.

---

## Modos de operación

```bash
make modo-osint       # Entorno OSINT con Tor validado
make modo-pentest     # Interfaz directa — solo objetivos autorizados
make modo-malware     # Análisis de malware en air-gap
make modo-forense     # Recogida de evidencias con cadena de custodia
make modo-wireless    # Pentesting inalámbrico en namespace dedicado
```

### Nota sobre pentesting inalámbrico
La interfaz inalámbrica se **mueve físicamente** a un namespace aislado. Esto evita que el modo monitor rompa tus circuitos Tor — un problema habitual al usar aircrack-ng o wifite en la misma interfaz que se emplea para el enrutamiento anónimo.

### Modo forense
```bash
CASE_ID="CASO-001" ANALYST="Tu Nombre" make modo-forense
```
- Calcula hash de la evidencia antes de cualquier análisis (SHA-256 + SHA-512)
- LiME para adquisición de RAM en vivo
- `dc3dd` para imágenes forenses de disco
- Análisis automatizado de memoria con Volatility3
- Registro de cadena de custodia — quién, cuándo, método, verificación de integridad

---

## Actualizaciones seguras

Las distribuciones rolling release pueden romper cosas sin avisar (ejemplo: el driver NVIDIA 590 eliminó el soporte para GTX 10xx sin previo aviso). El script de actualización gestiona esto:

```bash
sudo make actualizar
```

- Comprueba las noticias de Arch Linux en busca de intervenciones manuales necesarias
- Hace copia de seguridad del encabezado LUKS antes de tocar nada
- Detecta cambios en el kernel → reconstruye initramfs automáticamente + vuelve a firmar Secure Boot
- Verifica que todos los servicios críticos funcionan tras la actualización

---

## Limitaciones — léelas

- **Los nodos de salida de Tor** ven el tráfico no cifrado. Usa siempre HTTPS.
- **Los adversarios pasivos globales** pueden correlacionar el timing de Tor. Usa bridges para trabajo de alto riesgo.
- **La huella digital del navegador** sobrevive a Tor. Usa Tor Browser para reconocimiento web.
- **La memoria física** es vulnerable mientras el sistema está en ejecución (ataques de arranque en frío). AMD SME/SEV ofrece cifrado de RAM a nivel hardware.
- **Los identificadores hardware** (número de serie de CPU, IDs de BIOS) no se enmascaran por software.
- **El aislamiento por namespace** no equivale a un hipervisor. Para análisis serio de malware, usa QEMU dentro del namespace air-gap.

---

## Recursos en español

- [hack4u — s4vitar](https://hack4u.io) — Formación en hacking ético en español
- [HackTheBox en español](https://discord.gg/hackthebox) — Comunidad hispanohablante
- [The Hacker Way](https://www.thehackerway.com) — Blog técnico en español
- [Offensive Security (OSW)](https://www.offensive-security.com) — Certificaciones internacionales
- [Underc0de](https://underc0de.org) — Foro de seguridad en español
- [BlackArch Linux](https://blackarch.org) — Proyecto base
- [Proyecto Tor](https://www.torproject.org/es/) — Documentación en español

---

## Estructura del proyecto

```
fortaleza-blackarch/
├── Makefile                    # Punto de entrada — empieza aquí
├── README.md
├── CHANGELOG.md
├── LICENSE
├── checksums.sha256
└── scripts/
    ├── instalar.sh             # Instalador automatizado
    ├── blindar.sh              # Capa de blindaje
    ├── anti-forense.sh         # Eliminación de artefactos
    ├── arranque-seguro.sh      # Arranque seguro + TPM2
    ├── aislamiento-red.sh      # Namespaces de red
    ├── modo-forense.sh         # Evidencias + cadena de custodia
    ├── wireless-pentest.sh     # Namespace inalámbrico
    ├── actualizacion-segura.sh # Actualizaciones rolling seguras
    ├── panel-anonimato.sh      # Panel de anonimato
    └── construir-iso.sh        # Constructor de ISO personalizada
```

---

## Proyectos relacionados

- **Build privada:** `blank-0x/blackarch-hardened` — HP Workstation específico, layout de 3 discos
- **Versión en inglés:** [`blank-0x/blackarch-fortress`](https://github.com/blank-0x/blackarch-fortress)

---

## Licencia

MIT — Ver [LICENSE](LICENSE)

*Por [blank-0x](https://github.com/blank-0x)*
