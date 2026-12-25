PROJECT := DropCat.xcodeproj
SCHEME := DropCat
DERIVED_DATA ?= $(CURDIR)/.build
DIST_DIR ?= $(CURDIR)/dist
APP_VERSION ?= 0.1.21
APP_BUNDLE_NAME := DropCat
APP_DISPLAY_NAME := 抛猫
SIGN_IDENTITY ?= "Developer ID Application: chao Wang (83UAUWR23C)"
INSTALLER_SIGN_IDENTITY ?= "Developer ID Installer: chao Wang (83UAUWR23C)"
DEV_DATA_DIR ?= /tmp/dropcat-dev
DEV_WEB_PORT ?= 47891
DEV_WEB_STATIC_DIR ?= $(abspath $(CURDIR)/../windows/dist)
OPEN_BROWSER ?= 0
SKIP_BUILD ?= 0

.PHONY: generate build run-dev release test check-universal package-zip package-dmg create-dmg package-pkg package clean

generate:
	xcodegen generate --spec project.yml

build: generate
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Debug -derivedDataPath "$(DERIVED_DATA)" CODE_SIGNING_ALLOWED=NO build

# 隔离开发启动：不退出生产 DropCat、不读写生产库/钥匙串，直接读 apps/windows/dist 实现前端免重启刷新。
# 用法：make -C apps/macos run-dev [OPEN_BROWSER=1] [SKIP_BUILD=1] [DEV_WEB_PORT=47891] [DEV_DATA_DIR=/tmp/dropcat-dev]
run-dev:
	@if [ "$(SKIP_BUILD)" != "1" ]; then $(MAKE) build; fi
	@mkdir -p "$(DEV_DATA_DIR)"
	@rm -f "$(DEV_DATA_DIR)/bootstrap-url.txt"
	@echo "启动隔离开发实例：数据目录=$(DEV_DATA_DIR)，Web 静态目录=$(DEV_WEB_STATIC_DIR)，端口=$(DEV_WEB_PORT)"
	@( \
		for i in $$(seq 1 150); do \
			if [ -s "$(DEV_DATA_DIR)/bootstrap-url.txt" ]; then \
				url=$$(tr -d '\r\n' < "$(DEV_DATA_DIR)/bootstrap-url.txt"); \
				echo ""; \
				echo "============================================================"; \
				echo "DropCat Web 启动链接（30 秒内有效，一次性）："; \
				echo "  $$url"; \
				echo "前端热刷新：另开终端运行 npm --prefix apps/windows run build:watch"; \
				echo "============================================================"; \
				echo ""; \
				if [ "$(OPEN_BROWSER)" = "1" ]; then open "$$url"; fi; \
				exit 0; \
			fi; \
			sleep 0.1; \
		done; \
		echo "提示：未在 15 秒内检测到 bootstrap-url.txt，请检查端口 $(DEV_WEB_PORT) 是否被占用。"; \
	) & \
	printer_pid=$$!; \
	trap 'kill $$printer_pid 2>/dev/null || true' EXIT INT TERM; \
	DROPCAT_DATA_DIR="$(DEV_DATA_DIR)" \
	DROPCAT_WEB_AUTO_START=1 \
	DROPCAT_WEB_PORT="$(DEV_WEB_PORT)" \
	DROPCAT_WEB_STATIC_DIR="$(DEV_WEB_STATIC_DIR)" \
	DROPCAT_WEB_BOOTSTRAP_FILE="$(DEV_DATA_DIR)/bootstrap-url.txt" \
		"$(DERIVED_DATA)/Build/Products/Debug/$(APP_BUNDLE_NAME).app/Contents/MacOS/$(APP_BUNDLE_NAME)"

release: generate
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Release -derivedDataPath "$(DERIVED_DATA)" ARCHS='arm64 x86_64' ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO build
	@archs=$$(lipo -archs "$(DERIVED_DATA)/Build/Products/Release/DropCat.app/Contents/MacOS/DropCat"); echo "$$archs" | grep -qw arm64 && echo "$$archs" | grep -qw x86_64

package-zip: release
	mkdir -p "$(DIST_DIR)"
	rm -rf "$(DIST_DIR)/stage-zip" "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.zip"
	mkdir -p "$(DIST_DIR)/stage-zip"
	ditto "$(DERIVED_DATA)/Build/Products/Release/DropCat.app" "$(DIST_DIR)/stage-zip/$(APP_BUNDLE_NAME).app"
	touch "$(DIST_DIR)/stage-zip/$(APP_BUNDLE_NAME).app"
	codesign --force --deep --sign $(SIGN_IDENTITY) --options runtime --timestamp "$(DIST_DIR)/stage-zip/$(APP_BUNDLE_NAME).app"
	codesign --verify --deep --strict "$(DIST_DIR)/stage-zip/$(APP_BUNDLE_NAME).app"
	ditto -c -k --sequesterRsrc --keepParent "$(DIST_DIR)/stage-zip/$(APP_BUNDLE_NAME).app" "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.zip"
	rm -rf "$(DIST_DIR)/stage-zip"

package-dmg: release
	mkdir -p "$(DIST_DIR)"
	rm -rf "$(DIST_DIR)/stage-dmg" "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.dmg"
	mkdir -p "$(DIST_DIR)/stage-dmg"
	ditto "$(DERIVED_DATA)/Build/Products/Release/DropCat.app" "$(DIST_DIR)/stage-dmg/$(APP_BUNDLE_NAME).app"
	touch "$(DIST_DIR)/stage-dmg/$(APP_BUNDLE_NAME).app"
	codesign --force --deep --sign $(SIGN_IDENTITY) --options runtime --timestamp "$(DIST_DIR)/stage-dmg/$(APP_BUNDLE_NAME).app"
	codesign --verify --deep --strict "$(DIST_DIR)/stage-dmg/$(APP_BUNDLE_NAME).app"
	ln -s /Applications "$(DIST_DIR)/stage-dmg/Applications"
	$(MAKE) create-dmg DMG_SOURCE_DIR="$(DIST_DIR)/stage-dmg" DMG_OUTPUT="$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.dmg"
	rm -rf "$(DIST_DIR)/stage-dmg"

# du -A measures logical bytes, including files that occupy fewer blocks on APFS.
# Leave 32 MiB for filesystem metadata and allocation overhead in the image.
create-dmg:
	@test -n "$(DMG_SOURCE_DIR)" && test -n "$(DMG_OUTPUT)"
	@set -e; \
		df -h "$(DMG_SOURCE_DIR)" "$${TMPDIR:-/tmp}"; \
		usage=$$(/usr/bin/du -skA "$(DMG_SOURCE_DIR)"); \
		set -- $$usage; \
		image_mib=$$(( ($$1 + 1023) / 1024 + 32 )); \
		echo "DMG 容量：$$image_mib MiB（压缩前）"; \
		hdiutil create -volname "$(APP_DISPLAY_NAME)" -srcfolder "$(DMG_SOURCE_DIR)" \
			-megabytes "$$image_mib" -ov -format UDZO "$(DMG_OUTPUT)"

package-pkg: release
	mkdir -p "$(DIST_DIR)"
	rm -rf "$(DIST_DIR)/stage-pkg" "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.pkg"
	mkdir -p "$(DIST_DIR)/stage-pkg"
	ditto "$(DERIVED_DATA)/Build/Products/Release/DropCat.app" "$(DIST_DIR)/stage-pkg/$(APP_BUNDLE_NAME).app"
	touch "$(DIST_DIR)/stage-pkg/$(APP_BUNDLE_NAME).app"
	codesign --force --deep --sign $(SIGN_IDENTITY) --options runtime --timestamp "$(DIST_DIR)/stage-pkg/$(APP_BUNDLE_NAME).app"
	codesign --verify --deep --strict "$(DIST_DIR)/stage-pkg/$(APP_BUNDLE_NAME).app"
	"$(CURDIR)/scripts/build-pkg.sh" "$(DIST_DIR)/stage-pkg/$(APP_BUNDLE_NAME).app" "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.pkg" "$(APP_VERSION)" $(INSTALLER_SIGN_IDENTITY)
	rm -rf "$(DIST_DIR)/stage-pkg"

package: package-dmg package-pkg package-zip
	shasum -a 256 "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.dmg" "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.pkg" "$(DIST_DIR)/$(APP_DISPLAY_NAME)-$(APP_VERSION)-macOS-universal.zip" > "$(DIST_DIR)/SHA256SUMS.txt"
	ls -lh "$(DIST_DIR)"

test: generate
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Debug -derivedDataPath "$(DERIVED_DATA)" -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO test

# 同时检查 Swift 和 Rust 的 arm64 / x86_64 链接，不代表旧系统实机运行验证。
check-universal: generate
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Debug -derivedDataPath "$(DERIVED_DATA)" ARCHS='arm64 x86_64' ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO build
	@archs=$$(lipo -archs "$(DERIVED_DATA)/Build/Products/Debug/DropCat.app/Contents/MacOS/DropCat"); echo "$$archs" | grep -qw arm64 && echo "$$archs" | grep -qw x86_64

clean: generate
	xcodebuild -project $(PROJECT) -scheme $(SCHEME) -configuration Debug -derivedDataPath "$(DERIVED_DATA)" clean
	rm -rf "$(DIST_DIR)"
