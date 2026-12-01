/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef INC_DSACAP_H
#define INC_DSACAP_H

#include <stdint.h>

struct dsacap0_inter_domain_ops_t
{
    uint8_t type_conversion : 1;
    uint8_t reduce : 1;
    uint8_t reduce_with_dualcast : 1;
    uint8_t reserved : 1;
    uint8_t gather_copy : 1;
    uint8_t scatter_copy : 1;
    uint8_t scatter_fill : 1;
    uint8_t reserved2 : 1;
};
typedef struct dsacap0_inter_domain_ops_t dsacap0_inter_domain_ops_t;
static_assert(sizeof(dsacap0_inter_domain_ops_t) == sizeof(uint8_t));

struct dsacap0_t
{
    uint8_t max_sgl_size : 4;
    uint8_t max_gather_reduce_block_size : 4;
    dsacap0_inter_domain_ops_t operations_with_inter_domain_support;
    uint16_t reserved : 16;
    uint16_t sgl_formats_supported : 16;
    uint8_t max_sgl_descriptors_in_progress : 8;
    uint8_t reserved2 : 8;
};
typedef struct dsacap0_t dsacap0_t;
static_assert(sizeof(dsacap0_t) == sizeof(uint64_t));

struct dsacap1_fp_up_conversion_t
{
    uint16_t fp8_e5m2_to_fp16 : 1;
    uint16_t fp8_e5m2_to_bf16 : 1;
    uint16_t fp8_e5m2_to_fp32 : 1;
    uint16_t fp8_e4m3_to_fp16 : 1;
    uint16_t fp8_e4m3_to_bf16 : 1;
    uint16_t fp8_e4m3_to_fp32 : 1;
    uint16_t fp16_to_fp32 : 1;
    uint16_t bf16_to_fp32 : 1;
    uint16_t fp32_to_fp64 : 1;
    uint16_t reserved : 7;
};
typedef struct dsacap1_fp_up_conversion_t dsacap1_fp_up_conversion_t;
static_assert(sizeof(dsacap1_fp_up_conversion_t) == sizeof(uint16_t));

struct dsacap1_fp_down_conversion_t
{
    uint16_t fp16_to_fp8_e5m2 : 1;
    uint16_t bf16_to_fp8_e5m2 : 1;
    uint16_t fp32_to_fp8_e5m2 : 1;
    uint16_t fp16_to_fp8_e4m3 : 1;
    uint16_t bf16_to_fp8_e4m3 : 1;
    uint16_t fp32_to_fp8_e4m3 : 1;
    uint16_t fp32_to_fp16 : 1;
    uint16_t fp32_to_bf16 : 1;
    uint16_t fp64_to_fp32 : 1;
    uint16_t reserved : 7;
};
typedef struct dsacap1_fp_down_conversion_t dsacap1_fp_down_conversion_t;
static_assert(sizeof(dsacap1_fp_down_conversion_t) == sizeof(uint16_t));

struct dsacap1_t
{
    uint16_t data_types_supported;
    dsacap1_fp_up_conversion_t floating_point_up_conversion_support;
    dsacap1_fp_down_conversion_t floating_point_down_conversion_support;
    uint16_t compute_operations_supported;
};
typedef struct dsacap1_t dsacap1_t;
static_assert(sizeof(dsacap1_t) == sizeof(uint64_t));

struct dsacap2_t
{
    uint64_t source_operand_negation_supported : 1;
    uint64_t reserved0 : 1;
    uint64_t flush_to_zero_supported : 1;
    uint64_t denormal_as_zero_supported : 1;
    uint64_t reserved1 : 3;
    uint64_t signed_integer_supported : 1;
    uint64_t saturate_integer_result_supported : 1;
    uint64_t reserved2 : 3;
    uint64_t round_to_nearest_even : 1;
    uint64_t round_down : 1;
    uint64_t round_up : 1;
    uint64_t round_toward_zero : 1;
    uint64_t reserved3 : 4;
    uint64_t reserved4 : 44;
};
typedef struct dsacap2_t dsacap2_t;
static_assert(sizeof(dsacap2_t) == sizeof(uint64_t));

struct dsa_capabilities_t
{
    dsacap0_t dsacap0;
    dsacap1_t dsacap1;
    dsacap2_t dsacap2;
};
typedef struct dsa_capabilities_t dsa_capabilities_t;

#endif // INC_DSACAP_H
