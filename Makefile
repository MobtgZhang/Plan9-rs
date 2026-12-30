# =============================================================================
# Plan 9 from Outer Space — Rust Edition
#
# Build and QEMU smoke helpers for the supported boot targets:
#   x86 (IA32 UEFI), x86_64, aarch64, riscv64, loongarch64, mips64el
#
# All build orchestration is handled by:
#   cd source && cargo run -p build-tool -- [command]
#
# Usage:
#   make                          # Build ISO for the selected ARCH
#   make build-tool               # Build the build-tool itself
#   make kernel                   # Build kernel (and init) only
#   make init                     # Build init only
#   make esp                      # Build the EFI System Partition
#   make rootfs                   # Build the root filesystem
#   make iso                      # Build the bootable ISO
#   make check-all                # cargo check the bare-metal targets and IA32 loader
#   make clean                    # Clean build artifacts
#   make run                      # Launch the selected ARCH in QEMU
#   make run-console              # Launch QEMU with an interactive serial console
#   make run-serial               # Launch QEMU with serial output to a file
#   make boot-smoke               # Test the GOP menu, graphical console and shell
#   make help                     # Print this help message
#
# Override defaults:
#   make ARCH=aarch64             # x86 | x86_64 | aarch64 | riscv64 | loongarch64 | mips64el | ppc32
#   make MEM=512                  # QEMU memory in MB
# =============================================================================

CARGO      ?= cargo
ARCH       ?= x86_64
MEM        ?= 512
MIN_64BIT_MEM := 512
ARCH_64BIT := x86-compat x86_64 aarch64 riscv64 loongarch64 mips64el sparc64 power64
PPC32_MIN_MEM := 256
PPC32_MAX_MEM := 1024
MEM_MATRIX := 1024 2048 4096 8192
ifneq ($(filter $(ARCH),$(ARCH_64BIT)),)
MEM_MATRIX := $(MIN_64BIT_MEM) $(MEM_MATRIX)
else ifeq ($(ARCH),ppc32)
MEM_MATRIX := $(PPC32_MIN_MEM) 512 $(PPC32_MAX_MEM)
endif

X86_ALIASES := x86-native i386 i486 i586 i686
BOOT_ARCH   := $(if $(filter $(X86_ALIASES),$(ARCH)),x86,$(ARCH))
PROJECT_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
SOURCE_DIR   := $(PROJECT_ROOT)/source
BUILD_DIR    := $(PROJECT_ROOT)/build/$(ARCH)
ISO_FILE     = $(BUILD_DIR)/plan9.iso

# Cargo commands should run from source/ where the workspace is.
CARGO_CMD = cd $(SOURCE_DIR) && $(CARGO)

.PHONY: all build-tool kernel init esp rootfs iso alpha ofboot ofboot-smoke check-all clean firmware-x86 firmware-i386 firmware-mips64el run run-console run-serial boot-smoke net-smoke mount-smoke native-9p-smoke native-abi-smoke kernel-test panic-smoke rootdisk-smoke smp-stress rc-diff acid-smoke help

# =============================================================================
# Build targets (delegate to build-tool)
# =============================================================================

all: $(if $(filter ppc32,$(ARCH)),ofboot,iso)

build-tool:
	$(CARGO_CMD) build -p build-tool

kernel: build-tool
	$(CARGO_CMD) run -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" kernel

init: build-tool
	$(CARGO_CMD) run -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" init

esp: build-tool
	$(CARGO_CMD) run -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" esp

rootfs: build-tool
	$(CARGO_CMD) run -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" rootfs

iso: build-tool
	$(CARGO_CMD) run -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" iso

alpha:
	bash "$(PROJECT_ROOT)/scripts/build-alpha.sh" "$(ARCH)"

ofboot: build-tool
	$(CARGO_CMD) run -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" ofboot

OF_QEMU_sparc64 ?= qemu-system-sparc64
OF_QEMU_power64 ?= qemu-system-ppc64
OF_QEMU_ppc32 ?= qemu-system-ppc
T1_SIMULATOR ?= qemu-system-sparc64
T1_FIRMWARE ?=
OF_MACHINE_sparc64 := sun4u
OF_MACHINE_power64 := pseries
OF_SMP_power64 = -smp $(SMP)
SPARC64_MEMORY_FW := $(PROJECT_ROOT)/build/firmware/openbios-sparc64.elf
OF_SEED_sparc64 := --firmware-seed
OF_QEMU_DEVICES_power64 ?= -netdev user,id=pseries0 -device e1000e,netdev=pseries0,mac=52:54:00:12:34:56 -netdev user,id=pseries1,net=10.0.3.0/24 -device virtio-net-pci,disable-legacy=on,iommu_platform=on,netdev=pseries1,mac=52:54:00:12:34:57
OF_QEMU_DEVICES = $(OF_QEMU_DEVICES_$(ARCH))
OF_NET_PCI_sparc64 := ,bus=pciB
OF_NET_IOMMU_OPTION := ,iommu_platform=on
OF_NET_IOMMU = $(if $(findstring virtio-net-pci,$(QEMU_NIC)),$(OF_NET_IOMMU_OPTION))
OF_NET_NIC = $(QEMU_NIC)$(OF_NET_PCI_$(ARCH))$(OF_NET_IOMMU)

define run-of-smoke
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware $(OF_SEED_$(ARCH)) $(OF_SMOKE_FLAGS) "$(ARCH)" "$(BUILD_DIR)/$(OF_SMOKE_LOG)" -- \
		$(OF_QEMU_$(ARCH)) -M $(OF_MACHINE_$(ARCH)) $(OF_SMP_$(ARCH)) -m $(MEM) -vga none -display none -serial stdio -monitor none -audiodev none,id=audio0 \
		$(if $(OF_BIOS_$(ARCH)),-bios "$(OF_BIOS_$(ARCH))") \
		-kernel "$(BUILD_DIR)/plan9-ofboot.elf" -initrd "$(BUILD_DIR)/rootfs.cpio" $(OF_QEMU_DEVICES)
endef

ifeq ($(ARCH),ppc32)
PPC32_QEMU = $(OF_QEMU_ppc32) -M mac99,via=pmu -cpu 7447a -m "$(MEM)" -nographic -monitor none \
	-nic none -audiodev none,id=audio0 -kernel "$(BUILD_DIR)/plan9-ofboot.elf" -initrd "$(BUILD_DIR)/rootfs.cpio"

ofboot-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" $(FRAME_PRESSURE_FLAG) \
		"$(ARCH)" "$(BUILD_DIR)/ofboot-$(MEM)$(FRAME_PRESSURE_SUFFIX)-serial.log" -- \
		$(PPC32_QEMU) -serial stdio

boot-smoke: ofboot-smoke
run run-console run-serial: ofboot
	$(validate-memory)
	$(PPC32_QEMU) $(QEMU_STORAGE) $(QEMU_EXTRA_NETWORK) $(QEMU_ENTROPY) -serial $(if $(filter run-serial,$@),file:"$(BUILD_DIR)/serial.log",stdio)
else
ofboot-smoke: ofboot
	$(run-of-smoke)
endif

OF_SMOKE_LOG = ofboot-serial.log

ifeq ($(ARCH),sparc64)
.PHONY: t1-smoke
t1-smoke: ofboot
	python3 "$(PROJECT_ROOT)/scripts/sparc64-t1-smoke.py" "$(T1_SIMULATOR)" "$(T1_FIRMWARE)" "$(BUILD_DIR)" --cpus "$(SMP)"
endif

check-all: build-tool
	$(CARGO_CMD) run -p build-tool -- check-all

clean:
	$(CARGO_CMD) run -p build-tool -- clean

# =============================================================================
# QEMU launcher
#
# The EFI loader supplies the kernel with the memory map, init and rootfs.
# Boot the freshly built EFI media. loongson3-virt uses a FAT32 disk.
UEFI_FW_x86_64 ?= $(firstword $(wildcard /usr/share/ovmf/OVMF.fd /usr/share/qemu/OVMF.fd /usr/share/OVMF/OVMF_CODE_4M.fd))
UEFI_FW_aarch64 ?= $(firstword $(wildcard /usr/share/qemu-efi-aarch64/QEMU_EFI.fd /usr/share/edk2-aarch64/QEMU_EFI.fd))
UEFI_FW_riscv64 ?= $(firstword $(wildcard /usr/share/qemu-efi-riscv64/RISCV_VIRT_CODE.fd /usr/share/edk2-riscv64/RISCV_VIRT_CODE.fd))
UEFI_FW_loongarch64 ?= $(firstword $(wildcard /usr/share/qemu-efi-loongarch64/QEMU_EFI.fd /usr/share/edk2-loongarch64/QEMU_EFI.fd))
IA32_FIRMWARE_DIR := $(PROJECT_ROOT)/build/firmware
IA32_FIRMWARE_CODE := $(IA32_FIRMWARE_DIR)/edk2-i386-code.fd
IA32_FIRMWARE_VARS := $(IA32_FIRMWARE_DIR)/edk2-i386-vars.fd
IA32_FIRMWARE_REV := v9.2.0
IA32_FIRMWARE_SHA256_code := c8161f6e8464778e13795297e87f5e83cf97c8987480eea1d80742f6c98c18a9
IA32_FIRMWARE_SHA256_vars := 5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e
UEFI_FW_i386 ?= $(IA32_FIRMWARE_CODE)
UEFI_FW_x86 ?= $(UEFI_FW_i386)
UEFI_VARS_i386 ?= $(if $(filter $(IA32_FIRMWARE_CODE),$(UEFI_FW_x86)),$(IA32_FIRMWARE_VARS))
UEFI_VARS_x86 ?= $(UEFI_VARS_i386)
UEFI_FW_x86-compat ?= $(UEFI_FW_x86)
UEFI_VARS_x86-compat ?= $(if $(filter $(UEFI_FW_x86),$(UEFI_FW_x86-compat)),$(UEFI_VARS_x86))
UEFI_FW_x86-probe = $(UEFI_FW_x86)
UEFI_VARS_x86-probe = $(UEFI_VARS_x86)
MIPS_FIRMWARE := $(PROJECT_ROOT)/build/firmware/bios_loongson3.bin
MIPS_FIRMWARE_REV := 10b1d147c08812843b2053fa214a7b73b44a8c3a
MIPS_FIRMWARE_SHA256 := cda2abb0ea3a2467e27a31c95bbfc2fcbd684a49d843e69769b131b4d1bc4500
UEFI_FW_mips64el ?= $(MIPS_FIRMWARE)
UEFI_VARS_riscv64 ?= $(firstword $(wildcard /usr/share/qemu-efi-riscv64/RISCV_VIRT_VARS.fd /usr/share/edk2-riscv64/RISCV_VIRT_VARS.fd))
UEFI_VARS_loongarch64 ?= $(wildcard $(dir $(UEFI_FW_loongarch64))QEMU_VARS.fd)
UEFI_VARS_x86_64 ?= $(if $(filter %OVMF_CODE_4M.fd,$(UEFI_FW_x86_64)),$(dir $(UEFI_FW_x86_64))OVMF_VARS_4M.fd)
UEFI_FW = $(UEFI_FW_$(BOOT_ARCH))
UEFI_VARS = $(UEFI_VARS_$(BOOT_ARCH))
UEFI_PFLASH = -drive if=pflash,format=raw,readonly=on,file="$(UEFI_FW)" \
	-drive if=pflash,format=raw,snapshot=on,file="$(UEFI_VARS)"
UEFI_ARGS = $(if $(UEFI_VARS),$(UEFI_PFLASH),-bios "$(UEFI_FW)")

QEMU_UEFI_KEYBOARD = -device qemu-xhci -device usb-kbd
QEMU_VIRT_KEYBOARD = -device virtio-keyboard-device
QEMU_CPU_aarch64 ?= cortex-a72
QEMU_MACHINE_aarch64 = -M virt,gic-version=2,highmem-mmio=off -cpu $(QEMU_CPU_aarch64) -device ramfb $(QEMU_UEFI_KEYBOARD) $(QEMU_VIRT_KEYBOARD)
QEMU_MACHINE_riscv64 = -M virt -device VGA $(QEMU_UEFI_KEYBOARD) $(QEMU_VIRT_KEYBOARD)
QEMU_VIRT_KEYBOARD_loongarch64 = -device virtio-keyboard-pci
QEMU_MACHINE_loongarch64 = -M virt -cpu la464 -device VGA $(QEMU_UEFI_KEYBOARD) $(QEMU_VIRT_KEYBOARD_loongarch64)
SMP ?= 4
QEMU_MACHINE_x86 = -M q35 -cpu qemu32 $(if $(filter x86-probe,$(BOOT_ARCH)),,-smp $(SMP))
QEMU_MACHINE_x86-compat = -M q35 -cpu max -smp $(SMP)
QEMU_MACHINE_x86-probe = $(QEMU_MACHINE_x86)
QEMU_MIPS_ACCEL ?= -accel tcg,thread=multi
QEMU_MACHINE_mips64el = $(QEMU_MIPS_ACCEL) -M loongson3-virt -cpu Loongson-3A4000 -smp $(SMP) -device virtio-keyboard-pci
QEMU_NIC_mips64el = virtio-net-pci,romfile=
QEMU_NIC ?= $(or $(QEMU_NIC_$(BOOT_ARCH)),e1000)
# Regular boots provide kernel entropy even on virtual CPUs without a hardware RNG.
QEMU_RNG ?= $(if $(findstring virtio-rng,$(QEMU_EXTRA_NETWORK)),,-object rng-random,id=plan9rng,filename=/dev/urandom -device virtio-rng-pci,rng=plan9rng,disable-legacy=on)
run run-console run-serial: QEMU_ENTROPY = $(QEMU_RNG)
QEMU_BOOT = $(if $(filter mips64el,$(ARCH)),$(QEMU_MIPS_BOOT),-cdrom "$(ISO_FILE)")
QEMU_MIPS_BOOT = -drive if=none,id=esp,format=raw,snapshot=on,file="$(BUILD_DIR)/esp.img" \
	-device virtio-blk-pci,drive=esp,bootindex=0
QEMU_SYSTEM = qemu-system-$(if $(filter x86-compat,$(BOOT_ARCH)),x86_64,$(if $(filter x86 x86-probe,$(BOOT_ARCH)),i386,$(BOOT_ARCH)))
QEMU_CMD = $(QEMU_SYSTEM) $(QEMU_MACHINE_$(BOOT_ARCH)) -m $(MEM) $(UEFI_ARGS) $(QEMU_STORAGE) \
	-netdev user,id=net0$(QEMU_NET_OPTIONS) -device $(QEMU_NIC),netdev=net0 $(QEMU_EXTRA_NETWORK) \
	$(QEMU_ENTROPY) $(QEMU_BOOT) -monitor none

define validate-memory
	@case "$(MEM)" in ''|*[!0-9]*) echo "MEM must be an integer in MiB." >&2; exit 1;; esac; \
	if [ -n "$(filter $(ARCH),$(ARCH_64BIT))" ] && [ "$(MEM)" -lt "$(MIN_64BIT_MEM)" ]; then \
		echo "$(ARCH) requires at least $(MIN_64BIT_MEM) MiB of RAM." >&2; exit 1; \
	fi; \
	if [ "$(ARCH)" = ppc32 ] && { [ "$(MEM)" -lt "$(PPC32_MIN_MEM)" ] || [ "$(MEM)" -gt "$(PPC32_MAX_MEM)" ]; }; then \
		echo "ppc32 (Mac mini G4 A1103) supports 256..1024 MiB of RAM." >&2; exit 1; \
	fi
endef

FRAME_PRESSURE_FLAG = $(if $(filter 1,$(FRAME_PRESSURE)),--frame-pressure)
FRAME_PRESSURE_SUFFIX = $(if $(FRAME_PRESSURE_FLAG),-pressure)
.PHONY: memory-smoke memory-matrix
ifeq ($(ARCH),ppc32)
memory-smoke: ofboot-smoke
MEM_IMAGE_TARGET = ofboot
else
memory-smoke: QEMU_OUTPUT = -display none -serial stdio
memory-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --memory-mib "$(MEM)" $(FRAME_PRESSURE_FLAG) "$(ARCH)" "$(BUILD_DIR)/memory-$(MEM)$(FRAME_PRESSURE_SUFFIX)-serial.log" --
ifneq ($(filter $(ARCH),sparc64 power64),)
memory-smoke: OF_SMOKE_FLAGS = --memory-mib "$(MEM)" $(FRAME_PRESSURE_FLAG)
memory-smoke: OF_SMOKE_LOG = memory-$(MEM)$(FRAME_PRESSURE_SUFFIX)-serial.log
memory-smoke: OF_SEED_sparc64 =
memory-smoke: OF_QEMU_DEVICES =
memory-smoke: ofboot
	$(run-of-smoke)
ifeq ($(ARCH):$(MEM),sparc64:8192)
ifeq ($(strip $(OF_BIOS_sparc64)),)
memory-smoke: OF_BIOS_sparc64 = $(SPARC64_MEMORY_FW)
memory-smoke: $(SPARC64_MEMORY_FW)
endif
endif
MEM_IMAGE_TARGET = ofboot
else
UEFI_MEMORY_SMOKE = memory-smoke
MEM_IMAGE_TARGET = iso
endif
endif

memory-matrix: $(MEM_IMAGE_TARGET)
	@status=0; for memory in $(MEM_MATRIX); do \
		$(MAKE) -o $(MEM_IMAGE_TARGET) ARCH="$(ARCH)" BUILD_DIR="$(BUILD_DIR)" MEM="$$memory" memory-smoke || status=1; \
	done; exit $$status

.PHONY: firmware-sparc64
firmware-sparc64: $(SPARC64_MEMORY_FW)

$(SPARC64_MEMORY_FW): $(PROJECT_ROOT)/scripts/build-sparc64-firmware.sh
	+bash "$<" "$@"

firmware-i386: firmware-x86
firmware-x86: $(IA32_FIRMWARE_CODE) $(IA32_FIRMWARE_VARS)

$(IA32_FIRMWARE_CODE) $(IA32_FIRMWARE_VARS): $(IA32_FIRMWARE_DIR)/edk2-i386-%.fd:
	@mkdir -p "$(@D)"
	@set -eu; \
		temporary=$$(mktemp "$@.XXXXXX"); \
		trap 'rm -f "$$temporary" "$$temporary.bz2"' EXIT; \
		curl -fsSL --connect-timeout 10 --max-time 45 -o "$$temporary.bz2" \
			"https://raw.githubusercontent.com/qemu/qemu/$(IA32_FIRMWARE_REV)/pc-bios/$(@F).bz2" || \
		curl -fsSL --connect-timeout 10 --max-time 90 --retry 2 -o "$$temporary.bz2" \
			"https://cdn.jsdelivr.net/gh/qemu/qemu@$(IA32_FIRMWARE_REV)/pc-bios/$(@F).bz2"; \
		bzip2 -dc "$$temporary.bz2" > "$$temporary"; \
		printf '%s  %s\n' '$(IA32_FIRMWARE_SHA256_$*)' "$$temporary" | sha256sum -c -; \
		mv "$$temporary" "$@"

ifneq ($(filter x86 x86-compat x86-probe,$(BOOT_ARCH)),)
run run-console run-serial boot-smoke init-recovery-smoke net-smoke mount-smoke native-abi-smoke native-9p-smoke kernel-test panic-smoke rootdisk-smoke filesystem-smoke memory-smoke smp-stress swap-smoke rc-diff acid-smoke: $(filter $(IA32_FIRMWARE_CODE) $(IA32_FIRMWARE_VARS),$(UEFI_FW) $(UEFI_VARS))
endif

firmware-mips64el: $(MIPS_FIRMWARE)

$(MIPS_FIRMWARE):
	@mkdir -p "$(@D)"
	@set -eu; temporary=$$(mktemp "$@.XXXXXX"); trap 'rm -f "$$temporary"' EXIT; \
		curl --fail --location --connect-timeout 10 --max-time 90 --retry 2 --output "$$temporary" "https://raw.githubusercontent.com/loongson-community/firmware-nonfree/$(MIPS_FIRMWARE_REV)/uefi/loongson3-virt/bios_loongson3.bin"; \
		printf '%s  %s\n' '$(MIPS_FIRMWARE_SHA256)' "$$temporary" | sha256sum -c -; \
		mv "$$temporary" "$@"

ifeq ($(ARCH):$(UEFI_FW),mips64el:$(MIPS_FIRMWARE))
run run-console run-serial boot-smoke init-recovery-smoke net-smoke aan-smoke tls-smoke mount-smoke run-native-abi native-9p-smoke kernel-test panic-smoke rootdisk-smoke filesystem-smoke memory-smoke smp-stress swap-smoke rc-diff acid-smoke xhci-smoke password-smoke: firmware-mips64el
endif

run: QEMU_OUTPUT = -display gtk $(if $(filter mips64el,$(ARCH)),-serial stdio)
run-console: QEMU_OUTPUT = -display none -serial stdio
run-serial: QEMU_OUTPUT = -display none -serial file:"$(BUILD_DIR)/serial.log"
boot-smoke net-smoke mount-smoke native-9p-smoke native-abi-smoke rootdisk-smoke filesystem-smoke smp-stress rc-diff acid-smoke: QEMU_OUTPUT = -display none -serial stdio
run run-console run-serial boot-smoke init-recovery-smoke run-native-abi rootdisk-smoke smp-stress: QEMU_MACHINE_x86_64 = -cpu qemu64,+rdtscp -smp $(SMP)
run run-console run-serial init-recovery-smoke run-native-abi smp-stress: QEMU_MACHINE_aarch64 += -smp $(SMP)
run run-console run-serial smp-stress: QEMU_MACHINE_riscv64 += -smp $(SMP)
run run-console run-serial smp-stress: QEMU_MACHINE_loongarch64 += -smp $(SMP)
boot-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" "$(ARCH)" "$(BUILD_DIR)/smoke-serial.log" --
ifeq ($(ARCH),x86_64)
.PHONY: ac97-smoke ahci-smoke
ac97-smoke ahci-smoke: QEMU_OUTPUT = -display none -serial stdio
ac97-smoke: QEMU_MACHINE_x86_64 = -cpu max -smp $(SMP)
ac97-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --ac97 "$(ARCH)" "$(BUILD_DIR)/ac97-serial.log" --
ahci-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --ahci-storage "$(ARCH)" "$(BUILD_DIR)/ahci-serial.log" --
AMD64_DEVICE_SMOKES = ac97-smoke ahci-smoke
endif
ifneq ($(filter $(ARCH),sparc64 power64),)
.PHONY: xhci-smoke
xhci-smoke: OF_SMOKE_FLAGS = --xhci
xhci-smoke: OF_SMOKE_LOG = xhci-serial.log
xhci-smoke: ofboot
	$(run-of-smoke)
endif
ifneq ($(filter $(ARCH),x86_64 aarch64 riscv64 loongarch64 mips64el),)
.PHONY: xhci-smoke
xhci-smoke: QEMU_OUTPUT = -display none -serial stdio
xhci-smoke: QEMU_UEFI_KEYBOARD =
xhci-smoke: QEMU_VIRT_KEYBOARD =
xhci-smoke: QEMU_VIRT_KEYBOARD_loongarch64 =
xhci-smoke: QEMU_MACHINE_mips64el = $(QEMU_MIPS_ACCEL) -M loongson3-virt -cpu Loongson-3A4000 -smp $(SMP)
xhci-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --xhci "$(ARCH)" "$(BUILD_DIR)/xhci-serial.log" --
USB_DEVICE_SMOKES = xhci-smoke
endif
.PHONY: cpu-smoke
cpu-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --cpu-service "$(ARCH)" "$(BUILD_DIR)/cpu-serial.log" --
cpu-smoke: QEMU_OUTPUT = -display none -serial stdio
.PHONY: tls-smoke
tls-smoke: RUST_FACTOTUM ?= target/debug/rust-factotum
tls-smoke: SERVICE_SMOKE_FLAGS = --tls-service "$(abspath $(RUST_FACTOTUM))" $(VIRTIO_PASSWORD_FLAG)
ifneq ($(filter $(ARCH),sparc64 power64),)
tls-smoke: OF_SMOKE_FLAGS = $(SERVICE_SMOKE_FLAGS)
tls-smoke: OF_SMOKE_LOG = tls-service-serial.log
tls-smoke: ofboot
	$(run-of-smoke)
else
UEFI_TLS_SMOKE = tls-smoke
tls-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" $(SERVICE_SMOKE_FLAGS) "$(ARCH)" "$(BUILD_DIR)/tls-service-serial.log" --
tls-smoke: QEMU_OUTPUT = -display none -serial stdio
tls-smoke: QEMU_MACHINE_x86_64 = -cpu max -smp $(SMP)
tls-smoke: QEMU_CPU_aarch64 = neoverse-n2
endif
.PHONY: password-smoke
VIRTIO_PASSWORD_FLAG = $(if $(filter $(ARCH),riscv64 loongarch64 mips64el power64),--virtio-rng)
ifneq ($(filter $(ARCH),power64 sparc64),)
password-smoke: OF_SEED_sparc64 = $(if $(VIRTIO_PASSWORD_FLAG),,--firmware-seed)
password-smoke: OF_SMOKE_FLAGS = --passwords $(VIRTIO_PASSWORD_FLAG)
password-smoke: OF_SMOKE_LOG = password-serial.log
OF_PASSWORD_RNG_power64 = -object rng-random,id=password-rng,filename=/dev/urandom -device spapr-rng,rng=password-rng
password-smoke: OF_QEMU_DEVICES = $(if $(VIRTIO_PASSWORD_FLAG),,$(OF_PASSWORD_RNG_$(ARCH)))
password-smoke: ofboot
	$(run-of-smoke)
else
UEFI_PASSWORD_SMOKE = password-smoke
password-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --passwords $(VIRTIO_PASSWORD_FLAG) "$(ARCH)" "$(BUILD_DIR)/password-serial.log" --
password-smoke: QEMU_OUTPUT = -display none -serial stdio
password-smoke: QEMU_MACHINE_x86_64 = -cpu max -smp $(SMP)
password-smoke: QEMU_CPU_aarch64 = neoverse-n2
password-smoke: QEMU_MACHINE_mips64el = $(QEMU_MIPS_ACCEL) -M loongson3-virt -cpu Loongson-3A4000 -smp $(SMP)
endif
.PHONY: plumb-smoke
plumb-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" $(if $(RUST_PLUMBER),--rust-plumber "$(RUST_PLUMBER)",--plumber "$(PLAN9PORT)") "$(ARCH)" "$(BUILD_DIR)/plumb-serial.log" --
plumb-smoke: QEMU_OUTPUT = -display none -serial stdio
NET_SMOKE_FLAG = $(if $(filter 1,$(NET_RECOVERY)),--network-recovery,--network)
ifeq ($(ARCH),ppc32)
PPC32_QEMU_NIC = -netdev user,id=net0 -device e1000,mac=52:54:00:12:34:56,netdev=net0
net-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware $(NET_SMOKE_FLAG) \
		"$(ARCH)" "$(BUILD_DIR)/net-serial.log" -- $(PPC32_QEMU) -serial stdio $(PPC32_QEMU_NIC)
else ifneq ($(filter $(ARCH),sparc64 power64),)
net-smoke: OF_SMOKE_FLAGS = $(NET_SMOKE_FLAG)
net-smoke: OF_SMOKE_LOG = net-serial.log
aan-smoke: OF_SMOKE_FLAGS = $(AAN_SMOKE_FLAGS)
aan-smoke: OF_SMOKE_LOG = aan-serial.log
net-smoke aan-smoke tls-smoke: OF_QEMU_DEVICES = -netdev user,id=net0 -device $(OF_NET_NIC),mac=52:54:00:12:34:56,netdev=net0
net-smoke aan-smoke: ofboot
	$(run-of-smoke)
else
UEFI_NET_SMOKE = net-smoke
net-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" $(NET_SMOKE_FLAG) "$(ARCH)" "$(BUILD_DIR)/net-serial.log" --
ifneq ($(filter $(ARCH),x86_64 aarch64 riscv64 loongarch64 mips64el),)
UEFI_AAN_SMOKE = aan-smoke
aan-smoke: QEMU_OUTPUT = -display none -serial stdio
aan-smoke: QEMU_MACHINE_x86_64 = -cpu max -smp $(SMP)
aan-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" $(AAN_SMOKE_FLAGS) "$(ARCH)" "$(BUILD_DIR)/aan-serial.log" --
endif
endif
.PHONY: aan-smoke
AAN_SMOKE_FLAGS = --aan $(if $(NATIVE_AAN_ISO),--native-aan-iso "$(NATIVE_AAN_ISO)")
.PHONY: c-sdk elf-abi-fixture
c-sdk: build-tool
	$(CARGO_CMD) run --locked -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" c-sdk

elf-abi-fixture: build-tool
	$(CARGO_CMD) run --locked -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" elf-abi-fixture
MOUNT_SMOKE_FLAGS = --mount --elf-abi-fixture "$(BUILD_DIR)/plan9-elf-smoke" \
	--elf-interpreter-fixture "$(BUILD_DIR)/plan9-interp-main" "$(BUILD_DIR)/plan9-interp-smoke" \
	--elf-dynamic-fixture "$(BUILD_DIR)/plan9-dynamic-main" \
	--elf-init-fixtures "$(BUILD_DIR)/plan9-init-main" "$(BUILD_DIR)/plan9-init-legacy" "$(BUILD_DIR)/libplan9-init-smoke.so.1"
mount-smoke: elf-abi-fixture
ifeq ($(ARCH),ppc32)
mount-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" \
		$(MOUNT_SMOKE_FLAGS) \
		"$(ARCH)" "$(BUILD_DIR)/mount-serial.log" -- $(PPC32_QEMU) -serial stdio
else ifneq ($(filter $(ARCH),sparc64 power64),)
mount-smoke: OF_SMOKE_FLAGS = $(MOUNT_SMOKE_FLAGS)
mount-smoke: OF_SMOKE_LOG = mount-serial.log
mount-smoke: OF_SEED_sparc64 =
mount-smoke: QEMU_NIC = $(if $(filter power64,$(ARCH)),e1000e,e1000)
mount-smoke: OF_QEMU_DEVICES = -netdev user,id=net0 -device $(OF_NET_NIC),netdev=net0
mount-smoke: ofboot
	$(run-of-smoke)
native-abi-smoke: OF_SMOKE_FLAGS = --native-abi $(if $(NATIVE_PLAN9_ECHO),--native-plan9-echo "$(NATIVE_PLAN9_ECHO)")
native-abi-smoke: OF_SMOKE_LOG = native-abi-serial.log
native-abi-smoke: ofboot
	$(run-of-smoke)
else
UEFI_MOUNT_SMOKE = mount-smoke
mount-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" $(MOUNT_SMOKE_FLAGS) "$(ARCH)" "$(BUILD_DIR)/mount-serial.log" --
native-abi-smoke: run-native-abi
run-native-abi: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --native-abi $(if $(NATIVE_PLAN9_ECHO),--native-plan9-echo "$(NATIVE_PLAN9_ECHO)") $(if $(NATIVE_PLAN9_UTILITIES),--native-plan9-utilities "$(NATIVE_PLAN9_UTILITIES)") "$(ARCH)" "$(BUILD_DIR)/native-abi-serial.log" --
run-native-abi: QEMU_OUTPUT = -display none -serial stdio
.PHONY: run-native-abi
endif
NATIVE_9P_SMOKE_FLAGS = --plan9port "$(PLAN9PORT)" $(if $(PLAN9_TICKET_PORT),--ticket-port "$(PLAN9_TICKET_PORT)") $(if $(PLAN9_TICKET_PROTOCOL),--ticket-protocol "$(PLAN9_TICKET_PROTOCOL)") $(if $(RUST_VENTI),--rust-venti "$(RUST_VENTI)") $(if $(RUST_FOSSIL),--rust-fossil "$(RUST_FOSSIL)") $(if $(RUST_FACTOTUM),--rust-factotum "$(RUST_FACTOTUM)") $(if $(RUST_FACTOTUM_SERVER),--rust-factotum-server "$(RUST_FACTOTUM_SERVER)")
NATIVE_9P_SMOKE_FLAGS += $(if $(filter 1,$(PLAN9_TICKET_ROLES)),--ticket-roles)
ifeq ($(ARCH),ppc32)
native-9p-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware $(NATIVE_9P_SMOKE_FLAGS) \
		"$(ARCH)" "$(BUILD_DIR)/native-9p-serial.log" -- $(PPC32_QEMU) -serial stdio $(PPC32_QEMU_NIC) \
		-object rng-random,id=p9rng,filename=/dev/urandom -device virtio-rng-pci,rng=p9rng,disable-legacy=on
else ifneq ($(filter $(ARCH),sparc64 power64),)
native-9p-smoke: OF_SMOKE_FLAGS = $(NATIVE_9P_SMOKE_FLAGS)
native-9p-smoke: OF_SMOKE_LOG = native-9p-serial.log
native-9p-smoke: OF_SEED_sparc64 =
native-9p-smoke: QEMU_NIC = $(if $(filter power64,$(ARCH)),e1000e,e1000)
native-9p-smoke: OF_QEMU_DEVICES = -netdev user,id=net0 -device $(OF_NET_NIC),mac=52:54:00:12:34:56,netdev=net0
native-9p-smoke: ofboot
	$(run-of-smoke)
else
UEFI_NATIVE_9P_SMOKE = native-9p-smoke
native-9p-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" $(NATIVE_9P_SMOKE_FLAGS) "$(ARCH)" "$(BUILD_DIR)/native-9p-serial.log" --
endif
rc-diff: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --rc-reference "$(RC_REFERENCE)" "$(ARCH)" "$(BUILD_DIR)/rc-diff-serial.log" --
ROOTDISK_SMOKE_FLAGS = --rootdisk $(if $(ROOTDISK_WORKLOAD_ROUNDS),--rootdisk-workload-rounds "$(ROOTDISK_WORKLOAD_ROUNDS)")
ROOTDISK_SMOKE_FLAGS += $(if $(ROOTDISK_WORKLOAD_SECONDS),--rootdisk-workload-seconds "$(ROOTDISK_WORKLOAD_SECONDS)")
ifneq ($(strip $(ROOTDISK_WORKLOAD_ROUNDS)$(ROOTDISK_WORKLOAD_SECONDS)),)
rootdisk-smoke: QEMU_MACHINE_aarch64 += -smp $(SMP)
rootdisk-smoke: QEMU_MACHINE_riscv64 += -smp $(SMP)
rootdisk-smoke: QEMU_MACHINE_loongarch64 += -smp $(SMP)
endif
ifeq ($(PLAN9_ROOTDISK_WORKLOAD_SSHD),1)
rootdisk-smoke: QEMU_ENTROPY = $(QEMU_RNG)
endif
ifeq ($(ARCH),ppc32)
rootdisk-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" $(ROOTDISK_SMOKE_FLAGS) \
		"$(ARCH)" "$(BUILD_DIR)/rootdisk-serial.log" -- $(PPC32_QEMU) $(QEMU_ENTROPY) -serial stdio
else ifneq ($(filter $(ARCH),sparc64 power64),)
rootdisk-smoke: OF_SMOKE_FLAGS = $(ROOTDISK_SMOKE_FLAGS)
rootdisk-smoke: OF_SMOKE_LOG = rootdisk-serial.log
rootdisk-smoke: OF_SEED_sparc64 =
rootdisk-smoke: OF_QEMU_DEVICES = $(QEMU_ENTROPY)
rootdisk-smoke: ofboot
	$(run-of-smoke)
else
UEFI_ROOTDISK_SMOKE = rootdisk-smoke
rootdisk-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" $(ROOTDISK_SMOKE_FLAGS) "$(ARCH)" "$(BUILD_DIR)/rootdisk-serial.log" --
endif
.PHONY: filesystem-smoke
FAT32_STRESS_FLAG = $(if $(FAT32_STRESS_SECONDS),--fat32-stress-seconds "$(FAT32_STRESS_SECONDS)")
ifneq ($(strip $(FAT32_STRESS_SECONDS)),)
filesystem-smoke: QEMU_MACHINE_x86_64 += -smp $(SMP)
filesystem-smoke: QEMU_MACHINE_aarch64 += -smp $(SMP)
endif
ifeq ($(ARCH),ppc32)
filesystem-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" --filesystem-images $(FAT32_STRESS_FLAG) \
		"$(ARCH)" "$(BUILD_DIR)/filesystem-serial.log" -- $(PPC32_QEMU) -serial stdio
else ifneq ($(filter $(ARCH),sparc64 power64),)
filesystem-smoke: OF_SMOKE_FLAGS = --filesystem-images $(FAT32_STRESS_FLAG)
filesystem-smoke: OF_SMOKE_LOG = filesystem-serial.log
filesystem-smoke: OF_SEED_sparc64 =
filesystem-smoke: OF_QEMU_DEVICES =
filesystem-smoke: ofboot
	$(run-of-smoke)
else
UEFI_FILESYSTEM_SMOKE = filesystem-smoke
filesystem-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --filesystem-images $(FAT32_STRESS_FLAG) "$(ARCH)" "$(BUILD_DIR)/filesystem-serial.log" --
endif
.PHONY: init-recovery-smoke
ifeq ($(ARCH),ppc32)
init-recovery-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" \
		--init-recovery "$(ARCH)" "$(BUILD_DIR)/init-recovery-serial.log" -- $(PPC32_QEMU) -serial stdio
else ifneq ($(filter $(ARCH),sparc64 power64),)
init-recovery-smoke: OF_SMOKE_FLAGS = --init-recovery
init-recovery-smoke: OF_SMOKE_LOG = init-recovery-serial.log
init-recovery-smoke: OF_SEED_sparc64 =
init-recovery-smoke: OF_QEMU_DEVICES =
init-recovery-smoke: ofboot
	$(run-of-smoke)
else
UEFI_INIT_RECOVERY_SMOKE = init-recovery-smoke
init-recovery-smoke: QEMU_OUTPUT = -display none -serial stdio
init-recovery-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --init-recovery "$(ARCH)" "$(BUILD_DIR)/init-recovery-serial.log" --
endif
STRESS_SECONDS ?= 60
ifeq ($(ARCH),ppc32)
PPC32_BOOKE_MACHINE ?= ppce500
PPC32_BOOKE_QEMU = $(OF_QEMU_ppc32) -accel tcg,thread=multi -M $(PPC32_BOOKE_MACHINE) -cpu e500mc \
	-smp $(SMP) -m "$(MEM)" -nographic -monitor none -serial stdio -nic none \
	-kernel "$(BUILD_DIR)/kernel/plan9_kernel.elf" -initrd "$(BUILD_DIR)/rootfs.cpio"
smp-stress: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --epapr --memory-mib "$(MEM)" \
		--smp-stress-seconds "$(STRESS_SECONDS)" "$(ARCH)" "$(BUILD_DIR)/smp-stress-serial.log" -- \
		$(PPC32_BOOKE_QEMU)

.PHONY: booke-swap-smoke
booke-swap-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --epapr --memory-mib "$(MEM)" --swap-pressure \
		"$(ARCH)" "$(BUILD_DIR)/booke-swap-serial.log" -- $(PPC32_BOOKE_QEMU)
else ifeq ($(ARCH),power64)
smp-stress: OF_SMOKE_FLAGS = --smp-stress-seconds "$(STRESS_SECONDS)"
smp-stress: OF_SMOKE_LOG = smp-stress-serial.log
smp-stress: ofboot
	$(run-of-smoke)
else ifneq ($(filter $(ARCH),x86 x86_64 aarch64 mips64el riscv64 loongarch64),)
UEFI_SMP_STRESS = smp-stress
smp-stress: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --smp-stress-seconds "$(STRESS_SECONDS)" "$(ARCH)" "$(BUILD_DIR)/smp-stress-serial.log" --
else
smp-stress:
	@echo "ARCH=$(ARCH) has no SMP stress target." >&2
	@exit 1
endif

.PHONY: swap-smoke
ifeq ($(ARCH),ppc32)
swap-smoke: ofboot
	$(validate-memory)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" --swap-pressure \
		"$(ARCH)" "$(BUILD_DIR)/swap-serial.log" -- $(PPC32_QEMU) -serial stdio
else ifneq ($(filter $(ARCH),power64 sparc64),)
swap-smoke: OF_SMOKE_FLAGS = --swap-pressure
swap-smoke: OF_SMOKE_LOG = swap-serial.log
swap-smoke: ofboot
	$(run-of-smoke)
else ifneq ($(filter $(BOOT_ARCH),x86 x86_64 x86-compat aarch64 riscv64 loongarch64 mips64el),)
swap-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --swap-pressure "$(ARCH)" "$(BUILD_DIR)/swap-serial.log" --
swap-smoke: QEMU_OUTPUT = -display none -serial stdio
swap-smoke: QEMU_MACHINE_x86_64 = -cpu qemu64,+rdtscp -smp $(SMP)
swap-smoke: QEMU_MACHINE_aarch64 += -smp $(SMP)
swap-smoke: QEMU_MACHINE_riscv64 += -smp $(SMP)
swap-smoke: QEMU_MACHINE_loongarch64 += -smp $(SMP)
UEFI_SWAP_SMOKE = swap-smoke
endif
acid-smoke: QEMU_RUNNER = python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --acid "$(PLAN9PORT)/bin/acid" $(if $(NATIVE_ACID_ISO),--native-acid-iso "$(NATIVE_ACID_ISO)") "$(ARCH)" "$(BUILD_DIR)/acid-serial.log" --

kernel-test: BUILD_DIR := $(PROJECT_ROOT)/build/$(ARCH)/kernel-test
ifeq ($(ARCH),ppc32)
kernel-test: build-tool
	$(validate-memory)
	$(CARGO_CMD) run --locked -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" kernel-test-ofboot
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" \
		--kernel-test "$(ARCH)" "$(BUILD_DIR)/serial.log" -- $(PPC32_QEMU) -serial stdio
else ifneq ($(filter $(ARCH),sparc64 power64),)
kernel-test: OF_SMOKE_FLAGS = --kernel-test
kernel-test: OF_SMOKE_LOG = serial.log
kernel-test: OF_SEED_sparc64 =
kernel-test: OF_QEMU_DEVICES =
kernel-test: build-tool
	$(CARGO_CMD) run --locked -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" kernel-test-ofboot
	$(run-of-smoke)
else
kernel-test: QEMU_OUTPUT = -display none -serial stdio
kernel-test: build-tool
	$(validate-memory)
	@test "$(BOOT_ARCH)" != x86-probe
	@test -f "$(UEFI_FW)" || { echo "No UEFI firmware for $(ARCH)." >&2; exit 1; }
	rm -f "$(BUILD_DIR)/serial.log"
	cd "$(SOURCE_DIR)" && $(CARGO) run --locked -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" kernel-test-iso
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --kernel-test "$(ARCH)" "$(BUILD_DIR)/serial.log" -- $(QEMU_CMD) $(QEMU_OUTPUT)
endif

panic-smoke: BUILD_DIR := $(PROJECT_ROOT)/build/$(ARCH)/panic-smoke
ifeq ($(ARCH),ppc32)
panic-smoke: build-tool
	$(validate-memory)
	PLAN9_PANIC_SMOKE=1 $(MAKE) ARCH=ppc32 BUILD_DIR="$(BUILD_DIR)" ofboot
	cd "$(BUILD_DIR)" && sha256sum kernel/plan9_kernel.elf plan9-ofboot.elf rootfs.cpio > panic-images.sha256
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" --panic \
		"$(ARCH)" "$(BUILD_DIR)/halt-serial.log" -- $(PPC32_QEMU) -serial stdio
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" --panic --cpu-service \
		"$(ARCH)" "$(BUILD_DIR)/reboot-serial.log" -- $(PPC32_QEMU) -serial stdio -append service=cpu
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --open-firmware --memory-mib "$(MEM)" \
		--dump --dump-kernel "$(BUILD_DIR)/kernel/plan9_kernel.elf" \
		"$(ARCH)" "$(BUILD_DIR)/dump-serial.log" -- $(PPC32_QEMU) -serial stdio
else ifneq ($(filter $(ARCH),sparc64 power64),)
panic-smoke: OF_SMOKE_FLAGS = --panic
panic-smoke: OF_SMOKE_LOG = halt-serial.log
panic-smoke: OF_SEED_sparc64 =
panic-smoke: OF_QEMU_DEVICES =
panic-smoke: build-tool
	cd "$(SOURCE_DIR)" && PLAN9_PANIC_SMOKE=1 $(CARGO) run --locked -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" ofboot
	cd "$(BUILD_DIR)" && sha256sum kernel/plan9_kernel.elf plan9-ofboot.elf rootfs.cpio > panic-images.sha256
	$(run-of-smoke)
	$(subst --panic,--panic --cpu-service,$(subst halt-serial.log,reboot-serial.log,$(run-of-smoke))) -append service=cpu
	$(subst --panic,--dump --dump-kernel "$(BUILD_DIR)/kernel/plan9_kernel.elf",$(subst halt-serial.log,dump-serial.log,$(run-of-smoke)))
else
panic-smoke: QEMU_OUTPUT = -display none -serial stdio
panic-smoke: build-tool
	$(validate-memory)
	@test -f "$(UEFI_FW)" || { echo "No UEFI firmware for $(ARCH)." >&2; exit 1; }
	cd "$(SOURCE_DIR)" && PLAN9_PANIC_SMOKE=1 $(CARGO) run --locked -p build-tool -- --arch $(ARCH) --build-dir "$(BUILD_DIR)" iso
	cd "$(BUILD_DIR)" && sha256sum kernel/plan9_kernel.elf plan9.iso > panic-images.sha256
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --panic "$(ARCH)" "$(BUILD_DIR)/halt-serial.log" -- $(QEMU_CMD) $(QEMU_OUTPUT)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --panic --cpu-service "$(ARCH)" "$(BUILD_DIR)/reboot-serial.log" -- $(QEMU_CMD) $(QEMU_OUTPUT)
	python3 "$(PROJECT_ROOT)/scripts/boot-smoke.py" --dump --dump-kernel "$(BUILD_DIR)/kernel/plan9_kernel.elf" \
		"$(ARCH)" "$(BUILD_DIR)/dump-serial.log" -- $(QEMU_CMD) $(QEMU_OUTPUT)
endif

ifneq ($(ARCH),ppc32)
run run-console run-serial boot-smoke cpu-smoke $(UEFI_TLS_SMOKE) $(UEFI_INIT_RECOVERY_SMOKE) $(UEFI_PASSWORD_SMOKE) $(AMD64_DEVICE_SMOKES) $(USB_DEVICE_SMOKES) plumb-smoke $(UEFI_NET_SMOKE) $(UEFI_AAN_SMOKE) $(UEFI_MOUNT_SMOKE) $(UEFI_NATIVE_9P_SMOKE) run-native-abi $(UEFI_ROOTDISK_SMOKE) $(UEFI_FILESYSTEM_SMOKE) $(UEFI_MEMORY_SMOKE) $(UEFI_SMP_STRESS) $(UEFI_SWAP_SMOKE) rc-diff acid-smoke: iso
	$(validate-memory)
	@test -f "$(UEFI_FW)" || { echo "No UEFI firmware for $(ARCH); set UEFI_FW_$(BOOT_ARCH)." >&2; exit 1; }
	@if [ "$(ARCH)" = "riscv64" ] || [ -n "$(UEFI_VARS)" ]; then \
		test -f "$(UEFI_VARS)" || { echo "No UEFI variables image for $(ARCH); set UEFI_VARS_$(BOOT_ARCH)." >&2; exit 1; }; \
	fi
	$(QEMU_RUNNER) $(QEMU_CMD) $(QEMU_OUTPUT)
endif

# =============================================================================
# Help
# =============================================================================

help:
	@echo "Plan 9 Rust Build System"
	@echo ""
	@echo "Build targets (via build-tool):"
	@echo "  all          - Build everything (default)"
	@echo "  build-tool   - Build the Rust build tool"
	@echo "  kernel       - Build the kernel ELF"
	@echo "  init         - Build the init binary"
	@echo "  esp          - Build the EFI System Partition"
	@echo "  rootfs       - Build the root filesystem"
	@echo "  iso          - Build the bootable ISO image"
	@echo "  ofboot       - Build the sparc64, power64 or ppc32 Open Firmware image"
	@echo "  check-all    - cargo check the UEFI and Open Firmware targets"
	@echo "  clean        - Clean build artifacts"
	@echo ""
	@echo "Runtime targets:"
	@echo "  run          - Launch QEMU with a graphical console"
	@echo "  run-console  - Launch QEMU with an interactive serial console"
	@echo "  run-serial   - Launch QEMU with serial output to build/<arch>/serial.log"
	@echo "  boot-smoke   - Test the GOP menu, graphical keyboard and shell for UEFI system images"
	@echo "                 ARCH=x86-probe tests IA32 paging, PIT, ring 3 and protection faults"
	@echo "  ofboot-smoke - Test the Open Firmware system"
	@echo "  t1-smoke     - Test SPARC64 on T1 with T1_SIMULATOR and T1_FIRMWARE"
	@echo "  net-smoke    - Test DHCP, ICMP, TCP and UDP in QEMU"
	@echo "  mount-smoke  - Test authenticated 9P mounts and remote file operations in QEMU"
	@echo "  native-9p-smoke - Test factotum, Fossil and Venti with PLAN9PORT=/path/to/plan9port"
	@echo "                     Set RUST_VENTI=/path/to/rust-venti to test the Rust archive server"
	@echo "                     Set RUST_FOSSIL=/path/to/rust-fossil to inspect the native images"
	@echo "                    Set PLAN9_TICKET_PORT to test an independent Plan 9 authsrv instead"
	@echo "  native-abi-smoke - Test native a.out on IA32, AMD64, AArch64, RISC-V64, MIPS64EL, POWER64 or SPARC64"
	@echo "  c-sdk        - Build the Plan9-rs C system library and header for ARCH"
	@echo "  kernel-test  - Run the freestanding kernel tests for the selected architecture in QEMU"
	@echo "  panic-smoke  - Test panic diagnostics, halt and restart in QEMU"
	@echo "  rootdisk-smoke - Test local root checkpoint and recovery in QEMU"
	@echo "  filesystem-smoke - Check FAT32 read/write and EXT4, NTFS, UFS reads in QEMU"
	@echo "  init-recovery-smoke - Restart PID 1 while preserving the active login"
	@echo "  memory-smoke - Check usable RAM in the kernel"
	@echo "  swap-smoke   - Check disk-backed page eviction, restoration and slot reuse (512 MiB or smaller)"
	@echo "  memory-matrix - Test 512 MiB, 1, 2, 4 and 8 GiB on 64-bit ports (ppc32: 256, 512, 1024 MiB)"
	@echo "  firmware-sparc64 - Build the OpenBIOS image for the 8 GiB test"
	@echo "  ahci-smoke     - Test AMD64 AHCI block I/O across two controllers in QEMU"
	@echo "  password-smoke - Test local password provisioning on UEFI and Open Firmware guests"
	@echo "  ac97-smoke     - Test AMD64 AC'97 DMA, IRQ, playback and capture (QEMU with ALSA)"
	@echo "  aan-smoke      - Test AAN reconnection; set NATIVE_AAN_ISO for 9front interop"
	@echo "  plumb-smoke  - Test the mounted plumber with PLAN9PORT=/path/to/plan9port"
	@echo "                 or RUST_PLUMBER=/path/to/rust-plumber"
	@echo "  rc-diff      - Compare shell behavior with RC_REFERENCE=/path/to/plan9port/bin/rc"
	@echo "  acid-smoke   - Inspect an x86_64 crash with PLAN9PORT=/path/to/plan9port"
	@echo "                 Add NATIVE_ACID_ISO=/path/to/9front.iso for native acid"
	@echo ""
	@echo "Variables:"
	@echo "  ARCH=x86|x86-compat|x86-probe|x86_64|aarch64|riscv64|loongarch64|mips64el|sparc64|power64|ppc32"
	@echo "  x86 aliases: $(X86_ALIASES)"
	@echo "  MEM=512                    # QEMU memory in MiB, minimum 512 for 64-bit targets"
	@echo "  ARCH=ppc32                 # Mac mini G4 A1103, 256..1024 MiB"
	@echo ""
	@echo "Examples:"
	@echo "  make ARCH=aarch64 boot-smoke"
	@echo "  make ARCH=riscv64 run-console"
