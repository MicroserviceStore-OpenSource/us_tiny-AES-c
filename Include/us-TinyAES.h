#ifndef US_TINYAES_H
#define US_TINYAES_H

#include "uService.h"

/*
 * Default Status
 */
typedef enum
{
    usStatus_Success = 0,
    /* Operation not defined or access not granted */
    usStatus_InvalidOperation,
    /* Timeout occurred during operation */
    usStatus_Timeout,
    /* Microservice does not have any available session */
    usStatus_NoSessionSlotAvailable,
    /* Request to an invalid session */
    usStatus_InvalidSession,
    /* Invalid Parameter - Insufficient Input or Output Size */
    usStatus_InvalidParam_UnsufficientSize,
    /* Invalid Parameter - Input or Output exceeds allowed capacity */
    usStatus_InvalidParam_SizeExceedAllowed,
    /* Custom statuses defined by developer */
    usStatus_CustomStart = 32
} usStatus;

/* AES-128. ECB, CBC, and CTR are compiled in. */
#define US_TINYAES_KEY_SIZE     (16u)
#define US_TINYAES_BLOCK_SIZE   (16u)

/*
 * Max data per call: payload budget 244 bytes.
 * A block request carries sessionIndex (4) + dataLen (4) + data[].
 * 244 - 8 = 236, aligned down to a multiple of 16 -> 224.
 */
#define US_TINYAES_MAX_DATA_SIZE (224u)

typedef struct
{
    uint32_t sessionIndex;
} us_TinyAES_ctx;

SysStatus us_TinyAES_Initialise(void);

/*
 * Open a session and initialise an AES-128 context with key and IV.
 * key must be US_TINYAES_KEY_SIZE bytes. iv must be US_TINYAES_BLOCK_SIZE bytes.
 * Returns usStatus via outStatus when non-NULL; also returns the same code.
 */
uint8_t us_TinyAES_init_ctx_iv(us_TinyAES_ctx* ctx, const uint8_t* key, const uint8_t* iv);

/* Release the session held in ctx. */
uint8_t us_TinyAES_deinit_ctx(us_TinyAES_ctx* ctx);

/*
 * CBC encrypt/decrypt in place on buf.
 * length must be a multiple of US_TINYAES_BLOCK_SIZE and <= US_TINYAES_MAX_DATA_SIZE.
 * No padding is applied.
 */
uint8_t us_TinyAES_ECB_encrypt(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length);
uint8_t us_TinyAES_ECB_decrypt(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length);
uint8_t us_TinyAES_CBC_encrypt_buffer(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length);
uint8_t us_TinyAES_CBC_decrypt_buffer(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length);
uint8_t us_TinyAES_CTR_xcrypt_buffer(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length);

#endif /* US_TINYAES_H */
