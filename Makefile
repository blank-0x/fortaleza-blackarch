# =============================================================================
# fortaleza-blackarch — Makefile
# GitHub: https://github.com/blank-0x/fortaleza-blackarch
# Versión: 1.0.0
# =============================================================================

SHELL       := /bin/bash
VERSION     := 1.0.0
SCRIPTS     := scripts
LOG_DIR     := /var/log/fortaleza-blackarch

RED    := \033[0;31m
GREEN  := \033[0;32m
YELLOW := \033[1;33m
BLUE   := \033[0;34m
BOLD   := \033[1m
RESET  := \033[0m

.DEFAULT_GOAL := ayuda

.PHONY: ayuda
ayuda:
	@echo ""
	@echo -e "  $(BOLD)Fortaleza BlackArch v$(VERSION)$(RESET)"
	@echo -e "  $(BLUE)github.com/blank-0x/fortaleza-blackarch$(RESET)"
	@echo ""
	@echo -e "  $(BOLD)── INSTALACIÓN (en orden) ──────────────────────────$(RESET)"
	@echo "    make instalar          Instalador automatizado (cualquier hardware)"
	@echo "    make blindar           Blindaje (Tor + MAC + cortafuegos + kernel)"
	@echo "    make anti-forense      Eliminación de artefactos + borrado al apagar"
	@echo "    make netns             Namespaces de aislamiento de red"
	@echo "    make arranque-seguro   Arranque seguro + sellado LUKS2 con TPM2"
	@echo ""
	@echo -e "  $(BOLD)── MODOS DE OPERACIÓN ───────────────────────────────$(RESET)"
	@echo "    make modo-osint        OSINT (enrutado por Tor, validado)"
	@echo "    make modo-pentest      Pentesting (directo, solo objetivos autorizados)"
	@echo "    make modo-malware      Análisis de malware (air-gap)"
	@echo "    make modo-forense      Forense (solo lectura + cadena de custodia)"
	@echo "    make modo-wireless     Inalámbrico (namespace dedicado)"
	@echo ""
	@echo -e "  $(BOLD)── MANTENIMIENTO ────────────────────────────────────$(RESET)"
	@echo "    make actualizar        Actualización rolling segura"
	@echo "    make estado            Comprobación de postura de seguridad"
	@echo "    make iso               Construir ISO live personalizada"
	@echo "    make limpiar           Limpiar cachés + paquetes huérfanos"
	@echo "    make verificar         Verificar integridad de scripts"
	@echo "    make checksums         Generar sumas de verificación"
	@echo ""

.PHONY: check-root
check-root:
	@[ "$$(id -u)" -eq 0 ] || { echo -e "$(RED)[✗] Necesita root: sudo make $(MAKECMDGOALS)$(RESET)"; exit 1; }

.PHONY: instalar
instalar: check-root
	@mkdir -p $(LOG_DIR)
	@bash $(SCRIPTS)/instalar.sh 2>&1 | tee $(LOG_DIR)/instalar.log

.PHONY: blindar
blindar: check-root
	@bash $(SCRIPTS)/blindar.sh 2>&1 | tee $(LOG_DIR)/blindar.log

.PHONY: anti-forense
anti-forense: check-root
	@bash $(SCRIPTS)/anti-forense.sh 2>&1 | tee $(LOG_DIR)/anti-forense.log

.PHONY: netns
netns: check-root
	@bash $(SCRIPTS)/aislamiento-red.sh setup

.PHONY: arranque-seguro
arranque-seguro: check-root
	@bash $(SCRIPTS)/arranque-seguro.sh full

.PHONY: modo-osint
modo-osint: check-root
	@bash $(SCRIPTS)/aislamiento-red.sh setup 2>/dev/null || true
	@launch-osint bash

.PHONY: modo-pentest
modo-pentest: check-root
	@bash $(SCRIPTS)/aislamiento-red.sh setup 2>/dev/null || true
	@launch-pentest bash

.PHONY: modo-malware
modo-malware: check-root
	@launch-malware bash

.PHONY: modo-forense
modo-forense: check-root
	@bash $(SCRIPTS)/modo-forense.sh menu

.PHONY: modo-wireless
modo-wireless: check-root
	@bash $(SCRIPTS)/wireless-pentest.sh

.PHONY: actualizar
actualizar: check-root
	@bash $(SCRIPTS)/actualizacion-segura.sh

.PHONY: estado
estado:
	@bash $(SCRIPTS)/arranque-seguro.sh status
	@bash $(SCRIPTS)/aislamiento-red.sh status 2>/dev/null || true

.PHONY: iso
iso: check-root
	@bash $(SCRIPTS)/construir-iso.sh

.PHONY: limpiar
limpiar: check-root
	@pacman -Scc --noconfirm 2>/dev/null || true
	@pacman -Rs $$(pacman -Qdt 2>/dev/null) --noconfirm 2>/dev/null || true
	@journalctl --rotate && journalctl --vacuum-time=7d 2>/dev/null || true
	@echo -e "$(GREEN)[✓] Limpieza completada$(RESET)"

.PHONY: checksums
checksums:
	@find $(SCRIPTS) -name "*.sh" -exec sha256sum {} \; > checksums.sha256
	@sha256sum Makefile >> checksums.sha256
	@echo -e "$(GREEN)[✓] checksums.sha256 generado$(RESET)"

.PHONY: verificar
verificar:
	@[ -f checksums.sha256 ] \
		&& sha256sum -c checksums.sha256 \
		|| echo -e "$(YELLOW)[!] Ejecuta 'make checksums' primero$(RESET)"

.PHONY: version
version:
	@echo "fortaleza-blackarch v$(VERSION)"
	@echo "github.com/blank-0x/fortaleza-blackarch"
