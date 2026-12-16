ROOT_DIR   := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD_DIR  := $(ROOT_DIR)/build
OUT_UFW    := $(BUILD_DIR)/ChocolateFW.ufw
BLE_MAC    ?=

.PHONY: help setup setup-re build flash ble-flash probe test clean

help:
	@echo "midi-revchoco targets:"
	@echo "  make setup                                Clone/patch fw-AC63_BT_SDK + fetch pi32v2 toolchain"
	@echo "  make setup-re                             Fetch optional Ghidra/JDK/ghidra-jieli RE tools"
	@echo "  make build                        Compile custom firmware, pack & verify $(OUT_UFW)"
	@echo "  make flash [FW=...]               Flash firmware via USB HID OTA (4d4a:4155)"
	@echo "  make ble-flash BLE_MAC=AA:BB:CC:DD:EE:FF  Flash via BLE RCSP OTA (initial migration or recovery)"
	@echo "  make probe                        Probe connected USB HID OTA and ALSA MIDI devices"
	@echo "  make test                         Run jlufw and jl_flash unit test suites"
	@echo "  make clean                        Remove build/ directory"

setup:
	@$(ROOT_DIR)/scripts/setup_sdk.sh

setup-re:
	@$(ROOT_DIR)/scripts/setup_re_tools.sh

build:
	@$(ROOT_DIR)/scripts/build_firmware.sh

flash:
	@cd $(ROOT_DIR)/tools && python3 -u -m jl_flash flash --mode hid "$(if $(FW),$(FW),$(OUT_UFW))"

ble-flash:
	@if [ -z "$(BLE_MAC)" ]; then echo "Usage: make ble-flash BLE_MAC=AA:BB:CC:DD:EE:FF [FW=...]"; exit 1; fi
	@cd $(ROOT_DIR)/tools && python3 -u -m jl_flash ble-flash --timeout 20 "$(BLE_MAC)" "$(if $(FW),$(FW),$(OUT_UFW))"

probe:
	@cd $(ROOT_DIR)/tools && python3 -m jl_flash hid-probe || true
	@amidi -l 2>/dev/null || true

test:
	@cd $(ROOT_DIR)/tools && python3 -m unittest discover -s jlufw/tests -t . -v
	@cd $(ROOT_DIR)/tools && python3 -m unittest discover -s jl_flash/tests -t . -v

clean:
	@rm -rf $(BUILD_DIR)
