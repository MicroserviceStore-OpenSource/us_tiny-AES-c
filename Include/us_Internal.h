#ifndef __US_INTERNAL_H
#define __US_INTERNAL_H

#include "uService.h"

#include "us-TinyAES.h"

#include "tiny-AES-c/aes.h"

/*
 * Operations supported by this Microservice.
 */
typedef enum
{
    usOp_init_ctx_iv = 0,
    usOp_deinit_ctx,
    usOp_ecb_enc,
    usOp_ecb_dec,
    usOp_cbc_enc,
    usOp_cbc_dec,
    usOp_ctr_xcrypt
} usOperations;

/*
 * Request Package
 */
typedef struct
{
    uServicePackageHeader header;

    union
    {
        struct
        {
            uint8_t key[US_TINYAES_KEY_SIZE];
            uint8_t iv[US_TINYAES_BLOCK_SIZE];
        } init_ctx_iv;

        struct
        {
            uint32_t sessionIndex;
        } deinit_ctx;

        struct
        {
            uint32_t sessionIndex;
            size_t dataLen;
            uint8_t data[US_TINYAES_MAX_DATA_SIZE];
        } cbc;
    } payload;
} usRequestPackage;

/*
 * Response Package
 */
typedef struct
{
    uServicePackageHeader header;

    union
    {
        struct
        {
            uint32_t sessionIndex;
        } init_ctx_iv;

        struct
        {
            size_t dataLen;
            uint8_t data[US_TINYAES_MAX_DATA_SIZE];
        } cbc;
    } payload;
} usResponsePackage;

extern void us_memcpy(void* destination, const void* source, size_t length);
extern void us_memset(void* destination, uint8_t value, size_t length);
extern int us_memcmp(const void* ptr1, const void* ptr2, size_t length);

#endif /* __US_INTERNAL_H */
