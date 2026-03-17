# Registro de cambios — fortaleza-blackarch

Formato: [Versionado semántico](https://semver.org/lang/es/)  
GitHub: [blank-0x/fortaleza-blackarch](https://github.com/blank-0x/fortaleza-blackarch)

---

## [1.0.0] — 2025-03-17

### Añadido
- `instalar.sh` — Instalador automatizado independiente del hardware
  - Detección automática de CPU (Intel/AMD), RAM y tipo de disco
  - Sugerencia inteligente de disco (el más grande que no sea el de arranque)
  - Contraseña y usuario recogidos al inicio — el resto se ejecuta sin intervención
  - LUKS2 AES-XTS-512 / SHA-512 / Argon2id / 5000ms iter
  - Kernel linux-hardened + microcódigo correcto según CPU
  - SHA1 de strap.sh de BlackArch verificado antes de la ejecución
- `blindar.sh` — Capa completa de blindaje
- `anti-forense.sh` — Eliminación de artefactos + borrado al apagar
- `aislamiento-red.sh` — Namespaces de red (OSINT/pentest/malware/forense)
- `modo-forense.sh` — Adquisición de evidencias + cadena de custodia
- `wireless-pentest.sh` — Namespace inalámbrico dedicado
- `arranque-seguro.sh` — Arranque seguro + sellado LUKS2 con TPM2
- `actualizacion-segura.sh` — Gestor de actualizaciones rolling seguras
- `panel-anonimato.sh` — Panel de control de anonimato
- `construir-iso.sh` — Constructor de ISO personalizada
- `Makefile` — Punto de entrada con comandos en español
- `README.md` — Documentación completa con referencias a recursos hispanohablantes
- `LICENSE` — MIT
- `CHANGELOG.md` — Este archivo

---

*Mantenido por [blank-0x](https://github.com/blank-0x)*  
*Versión en inglés: [blank-0x/blackarch-fortress](https://github.com/blank-0x/blackarch-fortress)*
