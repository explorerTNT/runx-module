#---------------------------------------------------------------------------------
# Сборка домашней программы RunX Link (NRO, libnx).
#---------------------------------------------------------------------------------
ifeq ($(strip $(DEVKITPRO)),)
$(error "Переменная DEVKITPRO не задана. Укажите путь к devkitPro: export DEVKITPRO=<путь>/devkitpro")
endif

TOPDIR ?= $(CURDIR)
include $(DEVKITPRO)/libnx/switch_rules

TARGET      :=  runx-link
BUILD       :=  build
SOURCES     :=  source
DATA        :=  data
INCLUDES    :=  include

APP_TITLE    :=  RunX Link
APP_AUTHOR   :=  RunX Network
APP_VERSION  :=  0.1.0

LIBDIRS     :=  $(DEVKITPRO)/libnx $(PORTLIBS)

#---------------------------------------------------------------------------------
# если сборка идёт не из каталога build, рекурсивно вызываем себя оттуда
#---------------------------------------------------------------------------------
ifneq ($(BUILD),$(notdir $(CURDIR)))
#---------------------------------------------------------------------------------

export OUTPUT   :=  $(CURDIR)/$(TARGET)
export TOPDIR   :=  $(CURDIR)
export VPATH    :=  $(foreach dir,$(SOURCES),$(CURDIR)/$(dir)) \
                    $(foreach dir,$(DATA),$(CURDIR)/$(dir))

export DEPSDIR  :=  $(CURDIR)/$(BUILD)

CFILES      :=  $(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.c)))
CPPFILES    :=  $(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.cpp)))
SFILES      :=  $(foreach dir,$(SOURCES),$(notdir $(wildcard $(dir)/*.s)))
BINFILES    :=  $(foreach dir,$(DATA),$(notdir $(wildcard $(dir)/*.*)))

export LD   :=  $(CXX)

export OFILES   :=  $(CPPFILES:.cpp=.o) $(CFILES:.c=.o) $(SFILES:.s=.o) $(addsuffix .o,$(BINFILES))
export INCLUDE  :=  $(foreach dir,$(INCLUDES),-I$(CURDIR)/$(dir)) \
                    $(foreach dir,$(LIBDIRS),-I$(dir)/include) \
                    -I$(CURDIR)/$(BUILD)

# Флаги такие же, как у системного модуля: bare-metal aarch64 для Horizon.
export CFLAGS    :=  -g -Wall -O2 -ffunction-sections -fPIE -mtp=soft -march=armv8-a+crc+crypto -mtune=cortex-a57 -D__SWITCH__ $(INCLUDE)
export CXXFLAGS  :=  $(CFLAGS) -fno-rtti -fno-exceptions -std=gnu++20
export LDFLAGS   :=  -specs=$(DEVKITPRO)/libnx/switch.specs $(CXXFLAGS)
export LIBPATHS  :=  -L$(DEVKITPRO)/libnx/lib
.PHONY: $(BUILD) clean all

all: $(BUILD)

$(BUILD):
	@[ -d $@ ] || mkdir -p $@
	@$(MAKE) --no-print-directory -C $(BUILD) -f $(CURDIR)/Makefile

clean:
	@echo clean ...
	@rm -fr $(BUILD) $(TARGET).nro $(TARGET).nacp $(TARGET).elf

#---------------------------------------------------------------------------------
else

DEPENDS :=  $(OFILES:.o=.d)

LIBS    :=  -lnx

# Шрифты лежат в romfs и читаются программой как romfs:/font/..., поэтому nro собирается с каталогом romfs.
ROMFS := $(TOPDIR)/romfs

all: $(OUTPUT).nro

$(OUTPUT).nro: $(OUTPUT).elf $(OUTPUT).nacp $(wildcard $(ROMFS)/*/*) $(TOPDIR)/icon.jpg
	@elf2nro $< $@ --nacp=$(OUTPUT).nacp --romfsdir=$(ROMFS) --icon=$(TOPDIR)/icon.jpg
	@echo built ... $(notdir $@)

$(OUTPUT).elf: $(OFILES)

-include $(DEPSDIR)/*.d

endif
#---------------------------------------------------------------------------------
