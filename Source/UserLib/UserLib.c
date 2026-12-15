/*
 * @file
 * @brief Microservice API static library source file. Runs in caller context.
 ******************************************************************************/

/********************************* INCLUDES ***********************************/

#include "us-TinyAES.h"

#include "us_Internal.h"

#include "uService.h"

/***************************** MACRO DEFINITIONS ******************************/

/***************************** TYPE DEFINITIONS *******************************/
typedef struct
{
    struct
    {
        uint32_t initialised        : 1;
    } flags;

    /* Execution Index for Microservice interaction */
    uint32_t execIndex;
} uS_UserLibSettings;

/**************************** FUNCTION PROTOTYPES *****************************/

/******************************** VARIABLES ***********************************/
PRIVATE uS_UserLibSettings userLibSettings;

PRIVATE const char usUID[SYS_EXEC_NAME_MAX_LENGTH] = "TINYAES";

/***************************** PRIVATE FUNCTIONS *******************************/

/***************************** PUBLIC FUNCTIONS *******************************/
#define INITIALISE_FUNCTIONEXPAND(a, b, c) a##b##c
#define INITIALISE_FUNCTION(name) INITIALISE_FUNCTIONEXPAND(us_, name, _Initialise)
SysStatus INITIALISE_FUNCTION(USERVICE_NAME_NONSTR)(void)
{
    /* Get Microservice Execution Index */
    return uService_Initialise(usUID, &userLibSettings.execIndex);
}

uint8_t us_TinyAES_init_ctx_iv(us_TinyAES_ctx* ctx, const uint8_t* key, const uint8_t* iv)
{
    const uint32_t timeoutInMs = 2000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    request.header.operation = usOp_init_ctx_iv;
    request.header.length = sizeof(usRequestPackage);
    us_memcpy(request.payload.init_ctx_iv.key, key, US_TINYAES_KEY_SIZE);
    us_memcpy(request.payload.init_ctx_iv.iv, iv, US_TINYAES_BLOCK_SIZE);

    retVal = uService_RequestBlocker(userLibSettings.execIndex,
                                     (uServicePackage*)&request,
                                     (uServicePackage*)&response,
                                     timeoutInMs);

    if (retVal != SysStatus_Success || response.header.status != usStatus_Success)
    {
        return (uint8_t)((retVal != SysStatus_Success) ? usStatus_Timeout : response.header.status);
    }

    ctx->sessionIndex = response.payload.init_ctx_iv.sessionIndex;
    return usStatus_Success;
}

uint8_t us_TinyAES_deinit_ctx(us_TinyAES_ctx* ctx)
{
    const uint32_t timeoutInMs = 2000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    request.header.operation = usOp_deinit_ctx;
    request.header.length = sizeof(usRequestPackage);
    request.payload.deinit_ctx.sessionIndex = ctx->sessionIndex;

    retVal = uService_RequestBlocker(userLibSettings.execIndex,
                                     (uServicePackage*)&request,
                                     (uServicePackage*)&response,
                                     timeoutInMs);

    if (retVal != SysStatus_Success || response.header.status != usStatus_Success)
    {
        return (uint8_t)((retVal != SysStatus_Success) ? usStatus_Timeout : response.header.status);
    }

    return usStatus_Success;
}

PRIVATE uint8_t blockRequest(uint16_t operation, us_TinyAES_ctx* ctx, uint8_t* buf, size_t length, bool blockAligned)
{
    const uint32_t timeoutInMs = 2000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    if (length == 0u)
    {
        return usStatus_InvalidParam_UnsufficientSize;
    }
    if (blockAligned && ((length % US_TINYAES_BLOCK_SIZE) != 0u))
    {
        return usStatus_InvalidParam_UnsufficientSize;
    }
    if (length > US_TINYAES_MAX_DATA_SIZE)
    {
        return usStatus_InvalidParam_SizeExceedAllowed;
    }

    request.header.operation = operation;
    request.header.length = sizeof(usRequestPackage);
    request.payload.cbc.sessionIndex = ctx->sessionIndex;
    request.payload.cbc.dataLen = length;
    us_memcpy(request.payload.cbc.data, buf, length);

    retVal = uService_RequestBlocker(userLibSettings.execIndex,
                                     (uServicePackage*)&request,
                                     (uServicePackage*)&response,
                                     timeoutInMs);

    if (retVal != SysStatus_Success || response.header.status != usStatus_Success)
    {
        return (uint8_t)((retVal != SysStatus_Success) ? usStatus_Timeout : response.header.status);
    }

    us_memcpy(buf, response.payload.cbc.data, response.payload.cbc.dataLen);
    return usStatus_Success;
}

uint8_t us_TinyAES_ECB_encrypt(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length)
{
    return blockRequest(usOp_ecb_enc, ctx, buf, length, true);
}

uint8_t us_TinyAES_ECB_decrypt(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length)
{
    return blockRequest(usOp_ecb_dec, ctx, buf, length, true);
}

uint8_t us_TinyAES_CBC_encrypt_buffer(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length)
{
    return blockRequest(usOp_cbc_enc, ctx, buf, length, true);
}

uint8_t us_TinyAES_CBC_decrypt_buffer(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length)
{
    return blockRequest(usOp_cbc_dec, ctx, buf, length, true);
}

uint8_t us_TinyAES_CTR_xcrypt_buffer(us_TinyAES_ctx* ctx, uint8_t* buf, size_t length)
{
    return blockRequest(usOp_ctr_xcrypt, ctx, buf, length, false);
}
