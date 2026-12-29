// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0
/*
 * LZ4 kernel compatibility layer.
 *
 * The block compression and decompression core is vendored from upstream
 * lz4/lz4 v1.12.0 (lib/lz4.c and lib/lz4hc.c) and compiled as a single
 * translation unit with all upstream entry points made static so the
 * compiler keeps only the functions referenced by the kernel API below.
 *
 * The kernel-facing ABI remains the one in include/linux/lz4.h:
 * one-shot compression functions take an externally allocated workspace
 * instead of allocating a stream on the stack or heap.
 */

#include <linux/export.h>
#include <linux/kconfig.h>
#include <linux/module.h>
#include <linux/types.h>

/*
 * Compile upstream LZ4/HC in freestanding mode and make all its public
 * functions internal to this translation unit.  This matches the mode
 * documented in upstream lib/README.md for restricted environments.
 */
#define LZ4_FREESTANDING 1
#define LZ4_STATIC_LINKING_ONLY_DISABLE_MEMORY_ALLOCATION 1
#define LZ4_PUBLISH_STATIC_FUNCTIONS 1
#define LZ4_memcpy(d, s, n)	__builtin_memcpy((d), (s), (n))
#define LZ4_memmove(d, s, n)	__builtin_memmove((d), (s), (n))
#define LZ4_memset(p, v, n)	__builtin_memset((p), (v), (n))
#define LZ4_HEAPMODE 1
#define LZ4HC_HEAPMODE 1
#define LZ4LIB_VISIBILITY static __attribute__((unused))
#define LZ4_FORCE_NOINLINE static __attribute__((__noinline__))
#define LZ4_SEPARATE_FUNCTION LZ4_FORCE_NOINLINE
#define LZ4_DISABLE_DEPRECATE_WARNINGS

/*
 * Rename the upstream functions whose names are also part of the kernel
 * ABI (or whose signatures differ from the kernel ABI).  The wrapper
 * functions below use the original kernel names.
 */
#define LZ4_compress_default				lz4u_compress_default
#define LZ4_compress_fast				lz4u_compress_fast
#define LZ4_compress_destSize				lz4u_compress_destSize
#define LZ4_compress_fast_extState_fastReset		lz4u_compress_fast_extState_fastReset
#define LZ4_compress_HC					lz4u_compress_HC
#define LZ4_resetStreamHC				lz4u_resetStreamHC
#define LZ4_loadDictHC					lz4u_loadDictHC
#define LZ4_compress_HC_continue			lz4u_compress_HC_continue
#define LZ4_saveDictHC					lz4u_saveDictHC
#define LZ4_resetStream					lz4u_resetStream
#define LZ4_loadDict					lz4u_loadDict
#define LZ4_saveDict					lz4u_saveDict
#define LZ4_compress_fast_continue			lz4u_compress_fast_continue
#define LZ4_setStreamDecode				lz4u_setStreamDecode
#define LZ4_decompress_safe				lz4u_decompress_safe
#define LZ4_decompress_safe_partial			lz4u_decompress_safe_partial
#define LZ4_decompress_fast				lz4u_decompress_fast
#define LZ4_decompress_safe_continue			lz4u_decompress_safe_continue
#define LZ4_decompress_fast_continue			lz4u_decompress_fast_continue
#define LZ4_decompress_safe_usingDict			lz4u_decompress_safe_usingDict
#define LZ4_decompress_fast_usingDict			lz4u_decompress_fast_usingDict

/* Obsolete upstream HC wrappers have no kernel counterpart. */
#define LZ4_compressHC					lz4u_compressHC
#define LZ4_compressHC_limitedOutput			lz4u_compressHC_limitedOutput
#define LZ4_compressHC2					lz4u_compressHC2
#define LZ4_compressHC2_limitedOutput			lz4u_compressHC2_limitedOutput
#define LZ4_compressHC_withStateHC			lz4u_compressHC_withStateHC
#define LZ4_compressHC_limitedOutput_withStateHC	lz4u_compressHC_limitedOutput_withStateHC
#define LZ4_compressHC2_withStateHC			lz4u_compressHC2_withStateHC
#define LZ4_compressHC2_limitedOutput_withStateHC	lz4u_compressHC2_limitedOutput_withStateHC
#define LZ4_compressHC_continue				lz4u_compressHC_continue
#define LZ4_compressHC_limitedOutput_continue		lz4u_compressHC_limitedOutput_continue
#define LZ4_sizeofStreamStateHC				lz4u_sizeofStreamStateHC
#define LZ4_resetStreamStateHC				lz4u_resetStreamStateHC
#define LZ4_createHC					lz4u_createHC
#define LZ4_freeHC					lz4u_freeHC
#define LZ4_compressHC2_continue			lz4u_compressHC2_continue
#define LZ4_compressHC2_limitedOutput_continue		lz4u_compressHC2_limitedOutput_continue
#define LZ4_slideInputBufferHC				lz4u_slideInputBufferHC

#include "lz4.c"
#if IS_ENABLED(CONFIG_LZ4HC_COMPRESS)
#include "lz4hc.c"
#endif

/*
 * Restore the kernel-facing names before defining the compatibility
 * wrappers.  Upstream-only names keep their lz4u_ prefix.
 */
#undef LZ4_compress_default
#undef LZ4_compress_fast
#undef LZ4_compress_destSize
#undef LZ4_compress_fast_extState_fastReset
#undef LZ4_compress_HC
#undef LZ4_resetStreamHC
#undef LZ4_loadDictHC
#undef LZ4_compress_HC_continue
#undef LZ4_saveDictHC
#undef LZ4_resetStream
#undef LZ4_loadDict
#undef LZ4_saveDict
#undef LZ4_compress_fast_continue
#undef LZ4_setStreamDecode
#undef LZ4_decompress_safe
#undef LZ4_decompress_safe_partial
#undef LZ4_decompress_fast
#undef LZ4_decompress_safe_continue
#undef LZ4_decompress_fast_continue
#undef LZ4_decompress_safe_usingDict
#undef LZ4_decompress_fast_usingDict

#define LZ4_KERNEL_ASSERT_SIZE(cond, name) \
	typedef char lz4_assert_##name[(cond) ? 1 : -1]

LZ4_KERNEL_ASSERT_SIZE(sizeof(LZ4_stream_t) == LZ4_STREAM_MINSIZE,
		       stream_t_size);
LZ4_KERNEL_ASSERT_SIZE(sizeof(LZ4_streamDecode_t) == 32,
		       stream_decode_t_size);
#if IS_ENABLED(CONFIG_LZ4HC_COMPRESS)
LZ4_KERNEL_ASSERT_SIZE(sizeof(LZ4_streamHC_t) == 262200,
		       stream_hc_t_size);
LZ4_KERNEL_ASSERT_SIZE(LZ4_STREAMHC_EXTSIZE == 327784,
		       stream_hc_ext_size);
#endif

#if IS_ENABLED(CONFIG_LZ4_COMPRESS)
int LZ4_compress_default(const char *source, char *dest, int inputSize,
	int maxOutputSize, void *wrkmem)
{
	return LZ4_compress_fast_extState(wrkmem, source, dest, inputSize,
		maxOutputSize, LZ4_ACCELERATION_DEFAULT);
}
EXPORT_SYMBOL(LZ4_compress_default);

int LZ4_compress_fast(const char *source, char *dest, int inputSize,
	int maxOutputSize, int acceleration, void *wrkmem)
{
	return LZ4_compress_fast_extState(wrkmem, source, dest, inputSize,
		maxOutputSize, acceleration);
}
EXPORT_SYMBOL(LZ4_compress_fast);

int LZ4_compress_destSize(const char *source, char *dest, int *sourceSizePtr,
	int targetDstSize, void *wrkmem)
{
	return LZ4_compress_destSize_extState(wrkmem, source, dest,
		sourceSizePtr, targetDstSize, LZ4_ACCELERATION_DEFAULT);
}
EXPORT_SYMBOL(LZ4_compress_destSize);

int LZ4_compress_fast_extState_fastReset(void *state, const char *src,
	char *dest, int inputSize, int maxOutputSize, int acceleration)
{
	return lz4u_compress_fast_extState_fastReset(state, src, dest,
		inputSize, maxOutputSize, acceleration);
}
EXPORT_SYMBOL(LZ4_compress_fast_extState_fastReset);

void LZ4_resetStream(LZ4_stream_t *LZ4_stream)
{
	lz4u_resetStream(LZ4_stream);
}
EXPORT_SYMBOL(LZ4_resetStream);

int LZ4_loadDict(LZ4_stream_t *streamPtr, const char *dictionary,
	int dictSize)
{
	return lz4u_loadDict(streamPtr, dictionary, dictSize);
}
EXPORT_SYMBOL(LZ4_loadDict);

int LZ4_saveDict(LZ4_stream_t *streamPtr, char *safeBuffer, int dictSize)
{
	return lz4u_saveDict(streamPtr, safeBuffer, dictSize);
}
EXPORT_SYMBOL(LZ4_saveDict);

int LZ4_compress_fast_continue(LZ4_stream_t *streamPtr, const char *src,
	char *dest, int inputSize, int maxOutputSize, int acceleration)
{
	return lz4u_compress_fast_continue(streamPtr, src, dest, inputSize,
		maxOutputSize, acceleration);
}
EXPORT_SYMBOL(LZ4_compress_fast_continue);
#endif /* CONFIG_LZ4_COMPRESS */

#if IS_ENABLED(CONFIG_LZ4_DECOMPRESS)
int LZ4_decompress_safe(const char *source, char *dest, int compressedSize,
	int maxDecompressedSize)
{
	return lz4u_decompress_safe(source, dest, compressedSize,
		maxDecompressedSize);
}
EXPORT_SYMBOL(LZ4_decompress_safe);

int LZ4_decompress_safe_partial(const char *source, char *dest,
	int compressedSize, int targetOutputSize, int maxDecompressedSize)
{
	return lz4u_decompress_safe_partial(source, dest, compressedSize,
		targetOutputSize, maxDecompressedSize);
}
EXPORT_SYMBOL(LZ4_decompress_safe_partial);

int LZ4_decompress_fast(const char *source, char *dest, int originalSize)
{
	return lz4u_decompress_fast(source, dest, originalSize);
}
EXPORT_SYMBOL(LZ4_decompress_fast);

int LZ4_setStreamDecode(LZ4_streamDecode_t *LZ4_streamDecode,
	const char *dictionary, int dictSize)
{
	return lz4u_setStreamDecode(LZ4_streamDecode, dictionary, dictSize);
}
EXPORT_SYMBOL(LZ4_setStreamDecode);

int LZ4_decompress_safe_continue(LZ4_streamDecode_t *LZ4_streamDecode,
	const char *source, char *dest, int compressedSize,
	int maxDecompressedSize)
{
	return lz4u_decompress_safe_continue(LZ4_streamDecode, source, dest,
		compressedSize, maxDecompressedSize);
}
EXPORT_SYMBOL(LZ4_decompress_safe_continue);

int LZ4_decompress_fast_continue(LZ4_streamDecode_t *LZ4_streamDecode,
	const char *source, char *dest, int originalSize)
{
	return lz4u_decompress_fast_continue(LZ4_streamDecode, source, dest,
		originalSize);
}
EXPORT_SYMBOL(LZ4_decompress_fast_continue);

int LZ4_decompress_safe_usingDict(const char *source, char *dest,
	int compressedSize, int maxDecompressedSize, const char *dictStart,
	int dictSize)
{
	return lz4u_decompress_safe_usingDict(source, dest, compressedSize,
		maxDecompressedSize, dictStart, dictSize);
}
EXPORT_SYMBOL(LZ4_decompress_safe_usingDict);

int LZ4_decompress_fast_usingDict(const char *source, char *dest,
	int originalSize, const char *dictStart, int dictSize)
{
	return lz4u_decompress_fast_usingDict(source, dest, originalSize,
		dictStart, dictSize);
}
EXPORT_SYMBOL(LZ4_decompress_fast_usingDict);
#endif /* CONFIG_LZ4_DECOMPRESS */

#if IS_ENABLED(CONFIG_LZ4HC_COMPRESS)
int LZ4_compress_HC(const char *src, char *dst, int srcSize, int dstCapacity,
	int compressionLevel, void *wrkmem)
{
	if (!LZ4_initStreamHC(wrkmem, LZ4_STREAMHC_EXTSIZE))
		return 0;

	return LZ4_compress_HC_extStateHC_fastReset(wrkmem, src, dst,
		srcSize, dstCapacity, compressionLevel);
}
EXPORT_SYMBOL(LZ4_compress_HC);

void LZ4_resetStreamHC(LZ4_streamHC_t *streamHCPtr, int compressionLevel)
{
	if (LZ4_initStreamHC(streamHCPtr, LZ4_STREAMHC_EXTSIZE))
		LZ4_resetStreamHC_fast(streamHCPtr, compressionLevel);
}
EXPORT_SYMBOL(LZ4_resetStreamHC);

int LZ4_loadDictHC(LZ4_streamHC_t *streamHCPtr, const char *dictionary,
	int dictSize)
{
	return lz4u_loadDictHC(streamHCPtr, dictionary, dictSize);
}
EXPORT_SYMBOL(LZ4_loadDictHC);

int LZ4_compress_HC_continue(LZ4_streamHC_t *streamHCPtr, const char *src,
	char *dst, int srcSize, int maxDstSize)
{
	return lz4u_compress_HC_continue(streamHCPtr, src, dst, srcSize,
		maxDstSize);
}
EXPORT_SYMBOL(LZ4_compress_HC_continue);

int LZ4_saveDictHC(LZ4_streamHC_t *streamHCPtr, char *safeBuffer,
	int maxDictSize)
{
	return lz4u_saveDictHC(streamHCPtr, safeBuffer, maxDictSize);
}
EXPORT_SYMBOL(LZ4_saveDictHC);
#endif /* CONFIG_LZ4HC_COMPRESS */

MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION("LZ4 compressor and decompressor");
