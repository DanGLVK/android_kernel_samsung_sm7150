# SPDX-License-Identifier: GPL-2.0
#
# The upstream LZ4 block core is compiled once as a single translation unit.
# It is needed whenever any of the LZ4 compression/decompression or HC
# options is enabled.
ccflags-y += -O3

lz4_enabled := $(filter y,$(CONFIG_LZ4_COMPRESS) $(CONFIG_LZ4_DECOMPRESS) $(CONFIG_LZ4HC_COMPRESS))
lz4_modules := $(filter m,$(CONFIG_LZ4_COMPRESS) $(CONFIG_LZ4_DECOMPRESS) $(CONFIG_LZ4HC_COMPRESS))

ifneq ($(lz4_enabled),)
obj-y += lz4_kernel.o
else ifneq ($(lz4_modules),)
obj-m += lz4_kernel.o
endif

CFLAGS_lz4_kernel.o += -Wno-declaration-after-statement \
	-Wno-unused-function -Wno-deprecated-declarations \
	-Wno-missing-prototypes
