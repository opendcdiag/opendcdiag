/**
 *
 * @copyright
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 *
 * @test openssl_sha
 *
 * The test calculates 3 different checksums (sha256, sha384 and sha512) for a
 * given random-generated buffer and compares the results against
 * pre-calculated golden values.
 *
 */

#include "sandstone.h"

#if SANDSTONE_SSL_BUILD

#include "sandstone_ssl.h"

#include <memory>
#include <string.h>
#include <stdlib.h>

#define PLAINTEXT_SIZE              (512UL)
#define SHA_GOLDEN_ELEMS            (1024UL)
#define SHA_MAX_OFFSET              (512UL)

namespace {

struct sha_elem
{
    uint8_t plain_text[PLAINTEXT_SIZE];
    uint8_t sha256sum[SHA256_DIGEST_LENGTH];
    uint8_t sha384sum[SHA384_DIGEST_LENGTH];
    uint8_t sha512sum[SHA512_DIGEST_LENGTH];
};

struct sha_test
{
    sha_elem golden_elements[SHA_GOLDEN_ELEMS];
};

static int calculate_sha(const char *algorithm, const uint8_t *plaintext, uint8_t *digest,
                         unsigned int expected_length, size_t index)
{
    const EVP_MD *md = s_EVP_get_digestbyname(algorithm);
    if (!md) {
        log_skip(TestResourceIssueSkipCategory,
                 "%s EVP_get_digestbyname unavailable at corpus index %zu", algorithm, index);
        return EXIT_SKIP;
    }

    EVP_MD_CTX *mdctx = s_EVP_MD_CTX_new();
    if (!mdctx) {
        log_skip(TestResourceIssueSkipCategory,
                 "%s EVP_MD_CTX_new failed at corpus index %zu", algorithm, index);
        return EXIT_SKIP;
    }

    int result = EXIT_SUCCESS;
    unsigned int md_len = 0;
    if (s_EVP_DigestInit_ex(mdctx, md, NULL) != 1) {
        log_skip(TestResourceIssueSkipCategory,
                 "%s EVP_DigestInit_ex failed at corpus index %zu", algorithm, index);
        result = EXIT_SKIP;
    } else if (s_EVP_DigestUpdate(mdctx, plaintext, PLAINTEXT_SIZE) != 1) {
        log_error("%s EVP_DigestUpdate failed at corpus index %zu", algorithm, index);
        result = EXIT_FAILURE;
    } else if (s_EVP_DigestFinal_ex(mdctx, digest, &md_len) != 1) {
        log_error("%s EVP_DigestFinal_ex failed at corpus index %zu", algorithm, index);
        result = EXIT_FAILURE;
    } else if (md_len != expected_length) {
        log_error("%s EVP_DigestFinal_ex wrong length at corpus index %zu: got %u, expected %u",
                  algorithm, index, md_len, expected_length);
        result = EXIT_FAILURE;
    }
    s_EVP_MD_CTX_free(mdctx);
    return result;
}

#pragma GCC diagnostic ignored "-Waddress" // for builds we've linked to OpenSSL
static int ssl_sha_init(struct test* test)
{
    if (s_EVP_MD_CTX_new && s_EVP_MD_CTX_free && s_EVP_DigestInit_ex && s_EVP_DigestUpdate
            && s_EVP_DigestFinal_ex && s_EVP_get_digestbyname) {
        // Preserve the RNG draw previously used for the golden storage offset.
        (void) random64();
        std::unique_ptr<sha_test> sha_test_ptr(new sha_test);

        for (size_t i=0; i<SHA_GOLDEN_ELEMS; i++)
        {
            sha_elem *cursor = &sha_test_ptr->golden_elements[i];
            memset_random(&cursor->plain_text[0], PLAINTEXT_SIZE);

            /* Calculate sha checksums */
            int result = calculate_sha("sha256", cursor->plain_text, cursor->sha256sum, SHA256_DIGEST_LENGTH, i);
            if (result != EXIT_SUCCESS)
                return result;
            result = calculate_sha("sha384", cursor->plain_text, cursor->sha384sum, SHA384_DIGEST_LENGTH, i);
            if (result != EXIT_SUCCESS)
                return result;
            result = calculate_sha("sha512", cursor->plain_text, cursor->sha512sum, SHA512_DIGEST_LENGTH, i);
            if (result != EXIT_SUCCESS)
                return result;
        }

        test->data = sha_test_ptr.release();
        return EXIT_SUCCESS;
    }
    else {
        log_skip(TestResourceIssueSkipCategory, "OpenSSL library is not available or the current version is not supported");
        return EXIT_SKIP;
    }
}

static int ssl_sha_run(struct test* test, int cpu)
{
    sha_test *sha_test_ptr = (sha_test *) test->data;
    sha_elem *golden_elements = &sha_test_ptr->golden_elements[0];

    uint8_t our_arena[SHA_MAX_OFFSET + sizeof(sha_elem)];

    TEST_LOOP(test, 2) {
        const size_t our_offset = (random64() & 0x1ff) | 1;
        const size_t golden_idx = random64() & (SHA_GOLDEN_ELEMS - 1);
        sha_elem *golden_elem = &golden_elements[golden_idx];

        sha_elem *our_elem = (sha_elem *) (&our_arena[our_offset]);
        memcpy(&our_elem->plain_text, &golden_elem->plain_text[0], PLAINTEXT_SIZE);

        /* Calculate sha checksums */
        int result = calculate_sha("sha256", our_elem->plain_text, our_elem->sha256sum, SHA256_DIGEST_LENGTH, golden_idx);
        if (result != EXIT_SUCCESS)
            return result;
        result = calculate_sha("sha384", our_elem->plain_text, our_elem->sha384sum, SHA384_DIGEST_LENGTH, golden_idx);
        if (result != EXIT_SUCCESS)
            return result;
        result = calculate_sha("sha512", our_elem->plain_text, our_elem->sha512sum, SHA512_DIGEST_LENGTH, golden_idx);
        if (result != EXIT_SUCCESS)
            return result;

        /* Check result against golden values */
        memcmp_or_fail(&our_elem->sha256sum[0], &golden_elem->sha256sum[0], SHA256_DIGEST_LENGTH,
                "sha256sum values does not match.");
        memcmp_or_fail(&our_elem->sha384sum[0], &golden_elem->sha384sum[0], SHA384_DIGEST_LENGTH,
                "sha384sum values does not match.");
        memcmp_or_fail(&our_elem->sha512sum[0], &golden_elem->sha512sum[0], SHA512_DIGEST_LENGTH,
                "sha512sum values does not match.");
    }
    return EXIT_SUCCESS;
}

static int ssl_sha_cleanup(struct test *test)
{
    delete static_cast<sha_test *>(test->data);
    return EXIT_SUCCESS;
}

} // namespace

#else // !SANDSTONE_SSL_BUILD

static int ssl_sha_init(struct test *test)
{
    log_skip(OsNotSupportedSkipCategory, "Not supported on this OS");
    return EXIT_SKIP;
}

static int ssl_sha_run(struct test *test, int cpu)
{
    __builtin_unreachable();
}

static int ssl_sha_cleanup(struct test *test)
{
    return EXIT_SUCCESS;
}

#endif

DECLARE_TEST(openssl_sha, "Test calculating different sha checksums")
    .test_init = ssl_sha_init,
    .test_run = ssl_sha_run,
    .test_cleanup = ssl_sha_cleanup,
    .quality_level = TEST_QUALITY_PROD,
END_DECLARE_TEST
