OUTDIR := out
TITLE_ID := 4200000000005258
SD_ROOT := $(OUTDIR)/sd
TITLE_DIR := $(SD_ROOT)/atmosphere/contents/$(TITLE_ID)

export RUNX_MODULE_GIT_BRANCH   := $(shell git symbolic-ref --short HEAD)

ifeq ($(strip $(shell git status --porcelain 2> /dev/null)),)
export RUNX_MODULE_GIT_REVISION := $(RUNX_MODULE_GIT_BRANCH)-$(shell git rev-parse --short HEAD)
else
export RUNX_MODULE_GIT_REVISION := $(RUNX_MODULE_GIT_BRANCH)-$(shell git rev-parse --short HEAD)-dirty
endif

RUNX_MODULE_VERSION_MAJOR := $(shell grep 'define RUNX_MODULE_VERSION_MAJOR\b' runx_module/include/runx_version.h | tr -s [:blank:] | cut -d' ' -f3)
RUNX_MODULE_VERSION_MINOR := $(shell grep 'define RUNX_MODULE_VERSION_MINOR\b' runx_module/include/runx_version.h | tr -s [:blank:] | cut -d' ' -f3)
RUNX_MODULE_VERSION_MICRO := $(shell grep 'define RUNX_MODULE_VERSION_MICRO\b' runx_module/include/runx_version.h | tr -s [:blank:] | cut -d' ' -f3)
RUNX_MODULE_VERSION := $(RUNX_MODULE_VERSION_MAJOR).$(RUNX_MODULE_VERSION_MINOR).$(RUNX_MODULE_VERSION_MICRO)-$(RUNX_MODULE_GIT_REVISION)

all: dist

build:
	$(MAKE) -C Atmosphere-libs/libstratosphere nx_release
	$(MAKE) -C runx_module all

pack: build
	@mkdir -p $(TITLE_DIR)/flags
	@cp runx_module/out/nintendo_nx_arm64_armv8a/release/runx_module.nsp $(TITLE_DIR)/exefs.nsp
	@touch $(TITLE_DIR)/flags/boot2.flag
	@rm -f $(TITLE_DIR)/mitm.lst
	# Файл mitm.lst не поставляется: он заставляет систему ждать перехвата с начала загрузки,
	# а модуль выключен по умолчанию. Перехват регистрируется сам, когда модуль включён.

# Программа проверки замены имени: домашняя программа, собирается отдельно от модуля.
probe:
	$(MAKE) -C runx_probe

dist: pack
	@cd $(SD_ROOT); zip -r ../runx_module-$(RUNX_MODULE_VERSION).zip ./* > /dev/null; cd ../;

clean:
	$(MAKE) -C Atmosphere-libs/libstratosphere clean
	$(MAKE) -C runx_module clean

.PHONY: all build probe pack dist clean
