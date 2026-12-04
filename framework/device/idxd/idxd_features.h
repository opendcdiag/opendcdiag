/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef INC_IDXD_FEATURES_H
#define INC_IDXD_FEATURES_H

#include <stdint.h>

#include <accel-config/libaccel_config.h>

#ifdef __cplusplus
// for enum underlying value in C++ (std::to_underlying())
#include <utility>
#endif

enum idxd_features_e {
    idxd_feature_dsa,
    idxd_feature_iax,

    idxd_feature_dsa_v1,
    idxd_feature_dsa_v2,
    idxd_feature_dsa_v3,
    idxd_feature_iax_v1,
    idxd_feature_iax_v2,
    idxd_feature_iax_v3,

    idxd_feature_dsa_op_noop,
    idxd_feature_dsa_op_batch,
    idxd_feature_dsa_op_drain,
    idxd_feature_dsa_op_xlat_fetch,

    idxd_feature_op_memmove,
    idxd_feature_op_fill,
    idxd_feature_op_compare,
    idxd_feature_op_compare_pat,
    idxd_feature_op_crc_gen,
    idxd_feature_op_copy_with_crc_gen,
    idxd_feature_op_dif_check,
    idxd_feature_op_dif_insert,
    idxd_feature_op_dif_strip,
    idxd_feature_op_dif_update,
    idxd_feature_op_dix_gen,
    idxd_feature_op_cache_flush,
    idxd_feature_op_dual_cast,
    idxd_feature_op_create_delta,
    idxd_feature_op_apply_delta,
    idxd_feature_op_type_conv,
    idxd_feature_op_reduce,
    idxd_feature_op_reduce_dualcast,
    idxd_feature_op_gather_reduce,
    idxd_feature_op_gather_copy,
    idxd_feature_op_scatter_copy,
    idxd_feature_op_scatter_fill,

    idxd_feature_iax_op_noop,
    idxd_feature_iax_op_batch,
    idxd_feature_iax_op_drain,
    idxd_feature_iax_op_xlat_fetch,

    idxd_feature_op_crc64,
    idxd_feature_op_scan,
    idxd_feature_op_extract,
    idxd_feature_op_select,
    idxd_feature_op_expand,
    idxd_feature_op_compress,
    idxd_feature_op_decompress,
    idxd_feature_op_decrypt,
    idxd_feature_op_encrypt,

    // Total number of features defined
    idxd_feature_size
};
typedef unsigned __int128 device_features_t;
static_assert(((unsigned) idxd_feature_size) <= 128, "Too many idxd features defined");

#define IDXD_FEATURE_CONSTANT(id) (((device_features_t) 1) << (id))
#define IDXD_FEATURE_BIT(feature) IDXD_FEATURE_CONSTANT((unsigned) idxd_feature_ ## feature)

// Generic type-presence bits indicate that at least one device of that family
// exists in the system.
#define device_feature_dsa                  IDXD_FEATURE_BIT(dsa)
#define device_feature_iax                  IDXD_FEATURE_BIT(iax)

// Type-specific version bits avoid false positives on mixed systems such as
// DSA V1 plus IAX V2.
#define device_feature_dsa_v1               IDXD_FEATURE_BIT(dsa_v1)
#define device_feature_dsa_v2               IDXD_FEATURE_BIT(dsa_v2)
#define device_feature_dsa_v3               IDXD_FEATURE_BIT(dsa_v3)
#define device_feature_iax_v1               IDXD_FEATURE_BIT(iax_v1)
#define device_feature_iax_v2               IDXD_FEATURE_BIT(iax_v2)
#define device_feature_iax_v3               IDXD_FEATURE_BIT(iax_v3)

// Operation capability bits from accfg_device_get_op_cap().
// They indicate that at least one visible accelerator reports support
// for the given opcode. Common operations are split by device type since
// they may have different support levels.

// DSA common operations
#define device_feature_dsa_op_noop          IDXD_FEATURE_BIT(dsa_op_noop)
#define device_feature_dsa_op_batch         IDXD_FEATURE_BIT(dsa_op_batch)
#define device_feature_dsa_op_drain         IDXD_FEATURE_BIT(dsa_op_drain)
#define device_feature_dsa_op_xlat_fetch    IDXD_FEATURE_BIT(dsa_op_xlat_fetch)

// DSA-specific operations
#define device_feature_op_memmove           IDXD_FEATURE_BIT(op_memmove)
#define device_feature_op_fill              IDXD_FEATURE_BIT(op_fill)
#define device_feature_op_compare           IDXD_FEATURE_BIT(op_compare)
#define device_feature_op_compare_pat       IDXD_FEATURE_BIT(op_compare_pat)
#define device_feature_op_crc_gen           IDXD_FEATURE_BIT(op_crc_gen)
#define device_feature_op_copy_with_crc_gen IDXD_FEATURE_BIT(op_copy_with_crc_gen)
#define device_feature_op_dif_check         IDXD_FEATURE_BIT(op_dif_check)
#define device_feature_op_dif_insert        IDXD_FEATURE_BIT(op_dif_insert)
#define device_feature_op_dif_strip         IDXD_FEATURE_BIT(op_dif_strip)
#define device_feature_op_dif_update        IDXD_FEATURE_BIT(op_dif_update)
#define device_feature_op_dix_gen           IDXD_FEATURE_BIT(op_dix_gen)
#define device_feature_op_cache_flush       IDXD_FEATURE_BIT(op_cache_flush)
#define device_feature_op_dual_cast         IDXD_FEATURE_BIT(op_dual_cast)
#define device_feature_op_create_delta      IDXD_FEATURE_BIT(op_create_delta)
#define device_feature_op_apply_delta       IDXD_FEATURE_BIT(op_apply_delta)
#define device_feature_op_type_conv         IDXD_FEATURE_BIT(op_type_conv)
#define device_feature_op_reduce            IDXD_FEATURE_BIT(op_reduce)
#define device_feature_op_reduce_dualcast   IDXD_FEATURE_BIT(op_reduce_dualcast)
#define device_feature_op_gather_reduce     IDXD_FEATURE_BIT(op_gather_reduce)
#define device_feature_op_gather_copy       IDXD_FEATURE_BIT(op_gather_copy)
#define device_feature_op_scatter_copy      IDXD_FEATURE_BIT(op_scatter_copy)
#define device_feature_op_scatter_fill      IDXD_FEATURE_BIT(op_scatter_fill)

// IAX common operations
#define device_feature_iax_op_noop          IDXD_FEATURE_BIT(iax_op_noop)
#define device_feature_iax_op_batch         IDXD_FEATURE_BIT(iax_op_batch)
#define device_feature_iax_op_drain         IDXD_FEATURE_BIT(iax_op_drain)
#define device_feature_iax_op_xlat_fetch    IDXD_FEATURE_BIT(iax_op_xlat_fetch)

// IAX-specific operations
#define device_feature_op_crc64             IDXD_FEATURE_BIT(op_crc64)
#define device_feature_op_scan              IDXD_FEATURE_BIT(op_scan)
#define device_feature_op_extract           IDXD_FEATURE_BIT(op_extract)
#define device_feature_op_select            IDXD_FEATURE_BIT(op_select)
#define device_feature_op_expand            IDXD_FEATURE_BIT(op_expand)
#define device_feature_op_compress          IDXD_FEATURE_BIT(op_compress)
#define device_feature_op_decompress        IDXD_FEATURE_BIT(op_decompress)
#define device_feature_op_decrypt           IDXD_FEATURE_BIT(op_decrypt)
#define device_feature_op_encrypt           IDXD_FEATURE_BIT(op_encrypt)

#define IDXD_OPCODE_NOOP              0x00
#define IDXD_OPCODE_BATCH             0x01
#define IDXD_OPCODE_DRAIN             0x02
#define IDXD_OPCODE_MEMMOVE           0x03
#define IDXD_OPCODE_FILL              0x04
#define IDXD_OPCODE_COMPARE           0x05
#define IDXD_OPCODE_COMPARE_PAT       0x06
#define IDXD_OPCODE_CREATE_DELTA_REC  0x07
#define IDXD_OPCODE_APPLY_DELTA_REC   0x08
#define IDXD_OPCODE_DUAL_CAST         0x09
#define IDXD_OPCODE_XLAT_FETCH        0x0a
#define IDXD_OPCODE_CRC_GEN           0x10
#define IDXD_OPCODE_COPY_WITH_CRC_GEN 0x11
#define IDXD_OPCODE_DIF_CHECK         0x12
#define IDXD_OPCODE_DIF_INSERT        0x13
#define IDXD_OPCODE_DIF_STRIP         0x14
#define IDXD_OPCODE_DIF_UPDATE        0x15
#define IDXD_OPCODE_DIX_GEN           0x17
#define IDXD_OPCODE_TYPE_CONV         0x18
#define IDXD_OPCODE_REDUCE            0x19
#define IDXD_OPCODE_REDUCE_DUALCAST   0x1a
#define IDXD_OPCODE_GATHER_REDUCE     0x1b
#define IDXD_OPCODE_GATHER_COPY       0x1c
#define IDXD_OPCODE_SCATTER_COPY      0x1d
#define IDXD_OPCODE_SCATTER_FILL      0x1e
#define IDXD_OPCODE_CACHE_FLUSH       0x20
#define IDXD_OPCODE_DECRYPT           0x40
#define IDXD_OPCODE_ENCRYPT           0x41
#define IDXD_OPCODE_DECOMPRESS        0x42
#define IDXD_OPCODE_COMPRESS          0x43
#define IDXD_OPCODE_CRC64             0x44
#define IDXD_OPCODE_SCAN              0x50
#define IDXD_OPCODE_EXTRACT           0x52
#define IDXD_OPCODE_SELECT            0x53
#define IDXD_OPCODE_EXPAND            0x56

#ifdef __cplusplus
constexpr size_t IDXD_FEATURE_SIZE = std::to_underlying(idxd_feature_size);

#define IDXD_FEATURES_MASK(first, last) \
    (((~device_features_t{0}) >> (sizeof(device_features_t) * 8 - 1 - std::to_underlying(idxd_feature_ ## last))) & \
     ((~device_features_t{0}) << std::to_underlying(idxd_feature_ ## first)))

// ranges of features in the categories must be contiguous
constexpr device_features_t idxd_dev_type_features_mask = IDXD_FEATURES_MASK(dsa, iax_v3);
constexpr device_features_t idxd_dsa_operation_features_mask = IDXD_FEATURES_MASK(dsa_op_noop, op_scatter_fill);
constexpr device_features_t idxd_iax_operation_features_mask = IDXD_FEATURES_MASK(iax_op_noop, op_encrypt);
#undef IDXD_FEATURES_MASK

constexpr device_features_t idxd_all_features_mask =
    idxd_dev_type_features_mask | idxd_dsa_operation_features_mask | idxd_iax_operation_features_mask;

constexpr const char* idxd_feature_name(size_t i) {
    switch (i) {
        #define IDXD_FEATURE_NAME(x) case std::to_underlying(idxd_feature_ ## x): return #x
        IDXD_FEATURE_NAME(dsa);
        IDXD_FEATURE_NAME(iax);

        IDXD_FEATURE_NAME(dsa_v1);
        IDXD_FEATURE_NAME(dsa_v2);
        IDXD_FEATURE_NAME(dsa_v3);
        IDXD_FEATURE_NAME(iax_v1);
        IDXD_FEATURE_NAME(iax_v2);
        IDXD_FEATURE_NAME(iax_v3);

        IDXD_FEATURE_NAME(dsa_op_noop);
        IDXD_FEATURE_NAME(dsa_op_batch);
        IDXD_FEATURE_NAME(dsa_op_drain);
        IDXD_FEATURE_NAME(dsa_op_xlat_fetch);
        IDXD_FEATURE_NAME(op_memmove);
        IDXD_FEATURE_NAME(op_fill);
        IDXD_FEATURE_NAME(op_compare);
        IDXD_FEATURE_NAME(op_compare_pat);
        IDXD_FEATURE_NAME(op_crc_gen);
        IDXD_FEATURE_NAME(op_copy_with_crc_gen);
        IDXD_FEATURE_NAME(op_dif_check);
        IDXD_FEATURE_NAME(op_dif_insert);
        IDXD_FEATURE_NAME(op_dif_strip);
        IDXD_FEATURE_NAME(op_dif_update);
        IDXD_FEATURE_NAME(op_dix_gen);
        IDXD_FEATURE_NAME(op_cache_flush);
        IDXD_FEATURE_NAME(op_dual_cast);
        IDXD_FEATURE_NAME(op_create_delta);
        IDXD_FEATURE_NAME(op_apply_delta);
        IDXD_FEATURE_NAME(op_type_conv);
        IDXD_FEATURE_NAME(op_reduce);
        IDXD_FEATURE_NAME(op_reduce_dualcast);
        IDXD_FEATURE_NAME(op_gather_reduce);
        IDXD_FEATURE_NAME(op_gather_copy);
        IDXD_FEATURE_NAME(op_scatter_copy);
        IDXD_FEATURE_NAME(op_scatter_fill);

        IDXD_FEATURE_NAME(iax_op_noop);
        IDXD_FEATURE_NAME(iax_op_batch);
        IDXD_FEATURE_NAME(iax_op_drain);
        IDXD_FEATURE_NAME(iax_op_xlat_fetch);
        IDXD_FEATURE_NAME(op_crc64);
        IDXD_FEATURE_NAME(op_scan);
        IDXD_FEATURE_NAME(op_extract);
        IDXD_FEATURE_NAME(op_select);
        IDXD_FEATURE_NAME(op_expand);
        IDXD_FEATURE_NAME(op_compress);
        IDXD_FEATURE_NAME(op_decompress);
        IDXD_FEATURE_NAME(op_decrypt);
        IDXD_FEATURE_NAME(op_encrypt);
        #undef IDXD_FEATURE_NAME
        default: return nullptr;
    }
}

consteval device_features_t idxd_check_features_names() {
    for (size_t i = 0; i < IDXD_FEATURE_SIZE; i++) {
        device_features_t feature = device_features_t{1} << i;
        if ((!(idxd_all_features_mask & feature)) ^ (!idxd_feature_name(i))) {
            return feature;
        }
    }
    return device_features_t{0};
}
// check if the enum values, features mask and feature names are properly defined
static_assert(idxd_check_features_names() == device_features_t{0},
    "Feature masks or feature names are not properly defined");

// NOOP, BATCH, DRAIN and XLAT_FETCH exist in both opcode namespaces, so each entry
// records the family it was detected on.
static constexpr const struct { device_features_t feature; unsigned opcode; accfg_device_type dev_type; }
feature_to_opcode_map[] = {
    { device_feature_dsa_op_noop,           IDXD_OPCODE_NOOP,               ACCFG_DEVICE_DSA },
    { device_feature_iax_op_noop,           IDXD_OPCODE_NOOP,               ACCFG_DEVICE_IAX },
    { device_feature_dsa_op_batch,          IDXD_OPCODE_BATCH,              ACCFG_DEVICE_DSA },
    { device_feature_iax_op_batch,          IDXD_OPCODE_BATCH,              ACCFG_DEVICE_IAX },
    { device_feature_dsa_op_drain,          IDXD_OPCODE_DRAIN,              ACCFG_DEVICE_DSA },
    { device_feature_iax_op_drain,          IDXD_OPCODE_DRAIN,              ACCFG_DEVICE_IAX },
    { device_feature_dsa_op_xlat_fetch,     IDXD_OPCODE_XLAT_FETCH,         ACCFG_DEVICE_DSA },
    { device_feature_iax_op_xlat_fetch,     IDXD_OPCODE_XLAT_FETCH,         ACCFG_DEVICE_IAX },

    { device_feature_op_memmove,            IDXD_OPCODE_MEMMOVE,            ACCFG_DEVICE_DSA },
    { device_feature_op_fill,               IDXD_OPCODE_FILL,               ACCFG_DEVICE_DSA },
    { device_feature_op_compare,            IDXD_OPCODE_COMPARE,            ACCFG_DEVICE_DSA },
    { device_feature_op_compare_pat,        IDXD_OPCODE_COMPARE_PAT,        ACCFG_DEVICE_DSA },
    { device_feature_op_crc_gen,            IDXD_OPCODE_CRC_GEN,            ACCFG_DEVICE_DSA },
    { device_feature_op_copy_with_crc_gen,  IDXD_OPCODE_COPY_WITH_CRC_GEN,  ACCFG_DEVICE_DSA },
    { device_feature_op_dif_check,          IDXD_OPCODE_DIF_CHECK,          ACCFG_DEVICE_DSA },
    { device_feature_op_dif_insert,         IDXD_OPCODE_DIF_INSERT,         ACCFG_DEVICE_DSA },
    { device_feature_op_dif_strip,          IDXD_OPCODE_DIF_STRIP,          ACCFG_DEVICE_DSA },
    { device_feature_op_dif_update,         IDXD_OPCODE_DIF_UPDATE,         ACCFG_DEVICE_DSA },
    { device_feature_op_dix_gen,            IDXD_OPCODE_DIX_GEN,            ACCFG_DEVICE_DSA },
    { device_feature_op_cache_flush,        IDXD_OPCODE_CACHE_FLUSH,        ACCFG_DEVICE_DSA },
    { device_feature_op_dual_cast,          IDXD_OPCODE_DUAL_CAST,          ACCFG_DEVICE_DSA },
    { device_feature_op_create_delta,       IDXD_OPCODE_CREATE_DELTA_REC,   ACCFG_DEVICE_DSA },
    { device_feature_op_apply_delta,        IDXD_OPCODE_APPLY_DELTA_REC,    ACCFG_DEVICE_DSA },
    { device_feature_op_type_conv,          IDXD_OPCODE_TYPE_CONV,          ACCFG_DEVICE_DSA },
    { device_feature_op_reduce,             IDXD_OPCODE_REDUCE,             ACCFG_DEVICE_DSA },
    { device_feature_op_reduce_dualcast,    IDXD_OPCODE_REDUCE_DUALCAST,    ACCFG_DEVICE_DSA },
    { device_feature_op_gather_reduce,      IDXD_OPCODE_GATHER_REDUCE,      ACCFG_DEVICE_DSA },
    { device_feature_op_gather_copy,        IDXD_OPCODE_GATHER_COPY,        ACCFG_DEVICE_DSA },
    { device_feature_op_scatter_copy,       IDXD_OPCODE_SCATTER_COPY,       ACCFG_DEVICE_DSA },
    { device_feature_op_scatter_fill,       IDXD_OPCODE_SCATTER_FILL,       ACCFG_DEVICE_DSA },

    { device_feature_op_crc64,              IDXD_OPCODE_CRC64,              ACCFG_DEVICE_IAX },
    { device_feature_op_scan,               IDXD_OPCODE_SCAN,               ACCFG_DEVICE_IAX },
    { device_feature_op_extract,            IDXD_OPCODE_EXTRACT,            ACCFG_DEVICE_IAX },
    { device_feature_op_select,             IDXD_OPCODE_SELECT,             ACCFG_DEVICE_IAX },
    { device_feature_op_expand,             IDXD_OPCODE_EXPAND,             ACCFG_DEVICE_IAX },
    { device_feature_op_compress,           IDXD_OPCODE_COMPRESS,           ACCFG_DEVICE_IAX },
    { device_feature_op_decompress,         IDXD_OPCODE_DECOMPRESS,         ACCFG_DEVICE_IAX },
    { device_feature_op_decrypt,            IDXD_OPCODE_DECRYPT,            ACCFG_DEVICE_IAX },
    { device_feature_op_encrypt,            IDXD_OPCODE_ENCRYPT,            ACCFG_DEVICE_IAX },
};

template<accfg_device_type dev_type, device_features_t features>
consteval device_features_t idxd_check_features_opcodes() {
    device_features_t opcodes[256] = {};
    for (const auto& entry : feature_to_opcode_map) {
        if (entry.dev_type == dev_type) {
            if (opcodes[entry.opcode] != 0) {
                return opcodes[entry.opcode];
            }
            opcodes[entry.opcode] = entry.feature;
        }
    }
    device_features_t missing = features;
    for (auto feature : opcodes) {
        if ((feature != 0) && (!(features & feature))) {
            return feature;
        }
        missing &= (~feature);
    }
    return missing;
}
static_assert(idxd_check_features_opcodes<ACCFG_DEVICE_DSA, idxd_dsa_operation_features_mask>() == device_features_t{ 0 },
    "incorrect mapping for DSA features");
static_assert(idxd_check_features_opcodes<ACCFG_DEVICE_IAX, idxd_iax_operation_features_mask>() == device_features_t{ 0 },
    "incorrect mapping for IAX features");

#endif

// Further features can describe additional capabilities or type-specific ones.

// IDXD features are runtime-detected only; there are no compile-time feature bits.
static const device_features_t device_compiler_features = 0;

#endif // INC_IDXD_FEATURES_H
