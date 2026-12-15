#---------------------------------------------------------------------------------
# подключаем общую конфигурацию системного модуля stratosphere
#---------------------------------------------------------------------------------
THIS_MAKEFILE := $(abspath $(lastword $(MAKEFILE_LIST)))
CURRENT_DIRECTORY := $(abspath $(dir $(THIS_MAKEFILE)))
#---------------------------------------------------------------------------------
# Сертификат устройства для подмены при стёртом PRODINFO. Ключ генерируется при сборке из случайных
# чисел и в репозиторий не попадает. Генерация идёт до подключения общих правил: те перечисляют
# исходники в момент чтения этого файла.
#---------------------------------------------------------------------------------
DEVICE_CERT_CPP := $(CURDIR)/source/generated/runx_device_cert_data.cpp

# Проверка через shell, а не через wildcard: make кеширует список каталогов и не видит файл,
# созданный при чтении этого же файла. Блок работает только в первом проходе: этот Makefile
# перезапускает сам себя из каталога сборки, где CURDIR указывает уже не на исходники.
ifneq ($(__RECURSIVE__),1)
ifeq ($(filter clean,$(MAKECMDGOALS)),)
DEVICE_CERT_CHECK := $(shell test -s $(DEVICE_CERT_CPP) && echo ok)
ifeq ($(DEVICE_CERT_CHECK),)
$(shell bash $(CURDIR)/../tools/gen-device-cert.sh $(CURDIR))
DEVICE_CERT_CHECK := $(shell test -s $(DEVICE_CERT_CPP) && echo ok)
endif
ifeq ($(DEVICE_CERT_CHECK),)
$(error Не удалось сгенерировать сертификат устройства: нужны программы openssl и xxd и сценарий tools/gen-device-cert.sh)
endif
endif
endif

include $(dir $(abspath $(lastword $(MAKEFILE_LIST))))/../Atmosphere-libs/config/templates/stratosphere.mk

export RUNX_MODULE_GIT_BRANCH   := $(shell git symbolic-ref --short HEAD)

ifeq ($(strip $(shell git status --porcelain 2> /dev/null)),)
export RUNX_MODULE_GIT_REVISION := $(RUNX_MODULE_GIT_BRANCH)-$(shell git rev-parse --short HEAD)
else
export RUNX_MODULE_GIT_REVISION := $(RUNX_MODULE_GIT_BRANCH)-$(shell git rev-parse --short HEAD)-dirty
endif

CFLAGS		+= -DGIT_REVISION="\"${RUNX_MODULE_GIT_REVISION}\"" -DAMS_IMPL_ENABLE_LOG -DAMS_ENABLE_DETAILED_ASSERTIONS
CXXFLAGS	+= -DGIT_REVISION="\"${RUNX_MODULE_GIT_REVISION}\"" -DAMS_IMPL_ENABLE_LOG -DAMS_ENABLE_DETAILED_ASSERTIONS

ATMOSPHERE_SYSTEM_MODULE_TARGETS := nsp

#---------------------------------------------------------------------------------
# ниже этого места править ничего не нужно, если не добавляются правила
# для других расширений файлов
#---------------------------------------------------------------------------------
ifneq ($(__RECURSIVE__),1)
#---------------------------------------------------------------------------------

export TOPDIR	:=	$(CURDIR)

export VPATH	:=	$(foreach dir,$(SOURCES),$(CURDIR)/$(dir)) \
			$(foreach dir,$(DATA),$(CURDIR)/$(dir))

CFILES      :=	$(call FIND_SOURCE_FILES,$(SOURCES),c)
CPPFILES    :=	$(call FIND_SOURCE_FILES,$(SOURCES),cpp)
SFILES      :=	$(call FIND_SOURCE_FILES,$(SOURCES),s)

BINFILES	:=	$(foreach dir,$(DATA),$(notdir $(wildcard $(dir)/*.*)))

#---------------------------------------------------------------------------------
# для проектов на C++ используется CXX, для чистого C используется CC
#---------------------------------------------------------------------------------
ifeq ($(strip $(CPPFILES)),)
#---------------------------------------------------------------------------------
	export LD	:=	$(CC)
#---------------------------------------------------------------------------------
else
#---------------------------------------------------------------------------------
	export LD	:=	$(CXX)
#---------------------------------------------------------------------------------
endif
#---------------------------------------------------------------------------------

export OFILES	:=	$(addsuffix .o,$(BINFILES)) \
			$(CPPFILES:.cpp=.o) $(CFILES:.c=.o) $(SFILES:.s=.o)

export INCLUDE	:=	$(foreach dir,$(INCLUDES),-I$(CURDIR)/$(dir)) \
			$(foreach dir,$(LIBDIRS),-I$(dir)/include) \
			$(foreach dir,$(AMS_LIBDIRS),-I$(dir)/include) \
			-I$(CURDIR)/$(ATMOSPHERE_BUILD_DIR)

export LIBPATHS	:=	$(foreach dir,$(LIBDIRS),-L$(dir)/lib) $(foreach dir,$(AMS_LIBDIRS),-L$(dir)/$(ATMOSPHERE_LIBRARY_DIR))

export BUILD_EXEFS_SRC := $(TOPDIR)/$(EXEFS_SRC)

ifeq ($(strip $(CONFIG_JSON)),)
	jsons := $(wildcard *.json)
	ifneq (,$(findstring $(TARGET).json,$(jsons)))
		export APP_JSON := $(TOPDIR)/$(TARGET).json
	else
		ifneq (,$(findstring config.json,$(jsons)))
			export APP_JSON := $(TOPDIR)/config.json
		endif
	endif
else
	export APP_JSON := $(TOPDIR)/$(CONFIG_JSON)
endif

.PHONY: clean all check_lib

#---------------------------------------------------------------------------------
all: $(ATMOSPHERE_OUT_DIR) $(ATMOSPHERE_BUILD_DIR) $(ATMOSPHERE_LIBRARIES_DIR)/libstratosphere/$(ATMOSPHERE_LIBRARY_DIR)/libstratosphere.a
	@$(MAKE) __RECURSIVE__=1 OUTPUT=$(CURDIR)/$(ATMOSPHERE_OUT_DIR)/$(TARGET) \
	DEPSDIR=$(CURDIR)/$(ATMOSPHERE_BUILD_DIR) \
	--no-print-directory -C $(ATMOSPHERE_BUILD_DIR) \
	-f $(THIS_MAKEFILE)

$(ATMOSPHERE_LIBRARIES_DIR)/libstratosphere/$(ATMOSPHERE_LIBRARY_DIR)/libstratosphere.a: check_lib
	@$(SILENTCMD)echo "Checked library."

ifeq ($(ATMOSPHERE_CHECKED_LIBSTRATOSPHERE),1)
check_lib:
else
check_lib:
	@$(MAKE) --no-print-directory -C $(ATMOSPHERE_LIBRARIES_DIR)/libstratosphere -f $(ATMOSPHERE_LIBRARIES_DIR)/libstratosphere/libstratosphere.mk
endif

$(ATMOSPHERE_OUT_DIR) $(ATMOSPHERE_BUILD_DIR):
	@[ -d $@ ] || mkdir -p $@

#---------------------------------------------------------------------------------
clean:
	@echo clean ...
	@rm -fr $(ATMOSPHERE_OUT_DIR) $(ATMOSPHERE_BUILD_DIR) $(CURDIR)/source/generated $(CURDIR)/data


#---------------------------------------------------------------------------------
else
.PHONY:	all

DEPENDS	:=	$(OFILES:.o=.d)

#---------------------------------------------------------------------------------
# основные цели
#---------------------------------------------------------------------------------
all	:	$(foreach target,$(ATMOSPHERE_SYSTEM_MODULE_TARGETS),$(OUTPUT).$(target))

$(OUTPUT).kip :	$(OUTPUT).elf
$(OUTPUT).nsp :	$(OUTPUT).nso $(OUTPUT).npdm
$(OUTPUT).nso :	$(OUTPUT).elf

$(OUTPUT).elf :	$(OFILES)

$(OFILES) : $(ATMOSPHERE_LIBRARIES_DIR)/libstratosphere/$(ATMOSPHERE_LIBRARY_DIR)/libstratosphere.a

%.npdm  :   %.npdm.json
	@echo built ... $< $@
	@npdmtool $< $@
	@echo built ... $(notdir $@)

#---------------------------------------------------------------------------------
# для каждого используемого расширения двоичных данных нужно такое правило
#---------------------------------------------------------------------------------
%.bin.o	:	%.bin
#---------------------------------------------------------------------------------
	@echo $(notdir $<)
	@$(bin2o)

-include $(DEPENDS)

#---------------------------------------------------------------------------------------
endif
#---------------------------------------------------------------------------------------
