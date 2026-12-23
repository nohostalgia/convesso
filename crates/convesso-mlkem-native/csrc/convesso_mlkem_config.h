/*
 * The configuration convesso builds mlkem-native with (MLK_CONFIG_FILE): see
 * mlkem-native/mlkem/mlkem_native_config.h for every option.
 */
#ifndef CONVESSO_MLKEM_CONFIG_H
#define CONVESSO_MLKEM_CONFIG_H

/* ML-KEM-768 alone. */
#define MLK_CONFIG_PARAMETER_SET 768

/* A prefix of convesso's own, so that another copy of mlkem-native linked
 * into the same program (aws-lc, for one) never shares a symbol with this. */
#define MLK_CONFIG_NAMESPACE_PREFIX convesso_mlkem

/* Only the deterministic functions: the randomness comes from the caller, and
 * the library needs no randombytes(). */
#define MLK_CONFIG_NO_RANDOMIZED_API

/* One compilation unit (mlkem_native.c): every internal function is static. */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

/* The compiler's own memcpy and memset, so that a target without a C library
 * needs none of its headers: the calls they become are resolved by Rust's
 * compiler_builtins. MSVC keeps <string.h>. */
#if defined(__GNUC__)
#define MLK_CONFIG_CUSTOM_MEMCPY
#define MLK_CONFIG_CUSTOM_MEMSET
#define mlk_memcpy __builtin_memcpy
#define mlk_memset __builtin_memset
#endif

#endif /* !CONVESSO_MLKEM_CONFIG_H */
