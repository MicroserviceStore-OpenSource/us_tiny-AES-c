#define LOG_ERROR_ENABLED   1
#define LOG_WARNING_ENABLED 1
#define LOG_INFO_ENABLED    1
#include "uService.h"

#include "us-TinyAES.h"

#include "us_Internal.h"

#if !defined(AES128) || (AES128 != 1)
#error "AES-128 must be enabled for this Microservice"
#endif

#if !defined(ECB) || (ECB != 1) || !defined(CBC) || (CBC != 1) || !defined(CTR) || (CTR != 1)
#error "ECB, CBC, and CTR must be enabled for this Microservice"
#endif

#ifndef CFG_US_MAX_NUM_OF_SESSION
#define CFG_US_MAX_NUM_OF_SESSION   1
#endif

#define SESSION_ID(_execId, _index)       ((uint16_t)(((_execId) << 8) | (_index)))

typedef struct
{
    struct
    {
        uint32_t inUse      : 1;
        uint32_t sessionID  : 16;
    } flags;
    struct AES_ctx ctx;
} UserSession;

typedef struct
{
    UserSession userSessions[CFG_US_MAX_NUM_OF_SESSION];
    uint32_t numOfSessions;
} usSettings;

PRIVATE void startService(void);
PRIVATE void processRequest(uint8_t senderID, usRequestPackage* request);
PRIVATE void sendError(uint8_t receiverID, uint16_t operation, uint8_t status);

PRIVATE usSettings settings;

int main()
{
    SysStatus retVal;

    uService_PrintIntro();

    SYS_INITIALISE_IPC_MESSAGEBOX(retVal, CFG_US_MAX_NUM_OF_SESSION);
    if (retVal != SysStatus_Success)
    {
        LOG_ERROR("Failed to initialise MessageBox. Error : %d", retVal);
    }
    else
    {
        startService();
    }

    LOG_ERROR("Exiting the Microservice...");
    Sys_Exit();
}

PRIVATE void startService(void)
{
    usRequestPackage request;

    uint32_t sequenceNo; (void)sequenceNo;
    usStatus responseStatus;
    uint8_t senderID = 0xFF;

    while (true)
    {
        bool dataReceived = false;
        uint32_t receivedLen = 0;
        responseStatus = usStatus_Success;

        (void)Sys_IsMessageReceived(&dataReceived, &receivedLen, &sequenceNo);
        if (!dataReceived || receivedLen == 0)
        {
            Sys_WaitForEvent(SysEvent_IPCMessage, 0);
            continue;
        }

        if (receivedLen <= USERVICE_PACKAGE_HEADER_SIZE)
        {
            responseStatus = usStatus_InvalidParam_UnsufficientSize;
            LOG_PRINTF(" > Unsufficient Mandatory Received Length (%d)/(%d)",
                receivedLen, USERVICE_PACKAGE_HEADER_SIZE);
        }

        (void)Sys_ReceiveMessage(&senderID, (uint8_t*)&request, receivedLen, &sequenceNo);

        if (responseStatus != usStatus_Success)
        {
            sendError(senderID, request.header.operation, responseStatus);
            continue;
        }

        processRequest(senderID, &request);
    }
}

PRIVATE bool allocateSession(uint8_t senderID, uint32_t* sessionIndex, struct AES_ctx** ctx)
{
    uint32_t i;

    for (i = 0; i < CFG_US_MAX_NUM_OF_SESSION; i++)
    {
        UserSession* session = &settings.userSessions[i];
        if (!session->flags.inUse)
        {
            session->flags.inUse = 1u;
            session->flags.sessionID = SESSION_ID(senderID, i);
            settings.numOfSessions++;
            *sessionIndex = i;
            *ctx = &session->ctx;
            return true;
        }
    }

    return false;
}

PRIVATE usStatus checkSessionID(uint8_t senderID, uint32_t sessionIndex)
{
    uint16_t expectedSessionID;

    if (sessionIndex >= CFG_US_MAX_NUM_OF_SESSION)
    {
        return usStatus_InvalidSession;
    }

    expectedSessionID = SESSION_ID(senderID, sessionIndex);
    if (!settings.userSessions[sessionIndex].flags.inUse ||
        settings.userSessions[sessionIndex].flags.sessionID != expectedSessionID)
    {
        return usStatus_InvalidSession;
    }

    return usStatus_Success;
}

PRIVATE void processRequest(uint8_t senderID, usRequestPackage* request)
{
    usResponsePackage response;
    uint32_t sequenceNo;
    usStatus status;
    uint32_t sessionIndex;
    struct AES_ctx* aes_ctx;

    response.header = request->header;

    switch (request->header.operation)
    {
        case usOp_init_ctx_iv:
            if (settings.numOfSessions >= CFG_US_MAX_NUM_OF_SESSION)
            {
                sendError(senderID, request->header.operation, usStatus_NoSessionSlotAvailable);
                return;
            }

            if (!allocateSession(senderID, &sessionIndex, &aes_ctx))
            {
                sendError(senderID, request->header.operation, usStatus_NoSessionSlotAvailable);
                return;
            }

            AES_init_ctx_iv(aes_ctx, request->payload.init_ctx_iv.key, request->payload.init_ctx_iv.iv);

            response.header.status = usStatus_Success;
            response.header.length = sizeof(response.payload.init_ctx_iv);
            response.payload.init_ctx_iv.sessionIndex = sessionIndex;
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;

        case usOp_deinit_ctx:
            sessionIndex = request->payload.deinit_ctx.sessionIndex;
            status = checkSessionID(senderID, sessionIndex);
            if (status != usStatus_Success)
            {
                sendError(senderID, request->header.operation, status);
                return;
            }

            us_memset(&settings.userSessions[sessionIndex], 0, sizeof(settings.userSessions[sessionIndex]));
            if (settings.numOfSessions > 0u)
            {
                settings.numOfSessions--;
            }

            response.header.status = usStatus_Success;
            response.header.length = 0;
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;

        case usOp_ecb_enc:
        case usOp_ecb_dec:
        case usOp_cbc_enc:
        case usOp_cbc_dec:
        case usOp_ctr_xcrypt:
            sessionIndex = request->payload.cbc.sessionIndex;
            status = checkSessionID(senderID, sessionIndex);
            if (status != usStatus_Success)
            {
                sendError(senderID, request->header.operation, status);
                return;
            }

            if (request->payload.cbc.dataLen == 0u)
            {
                sendError(senderID, request->header.operation, usStatus_InvalidParam_UnsufficientSize);
                return;
            }

            if ((request->header.operation != usOp_ctr_xcrypt) &&
                ((request->payload.cbc.dataLen % US_TINYAES_BLOCK_SIZE) != 0u))
            {
                sendError(senderID, request->header.operation, usStatus_InvalidParam_UnsufficientSize);
                return;
            }

            if (request->payload.cbc.dataLen > US_TINYAES_MAX_DATA_SIZE)
            {
                sendError(senderID, request->header.operation, usStatus_InvalidParam_SizeExceedAllowed);
                return;
            }

            us_memcpy(response.payload.cbc.data, request->payload.cbc.data, request->payload.cbc.dataLen);

            if (request->header.operation == usOp_ecb_enc ||
                request->header.operation == usOp_ecb_dec)
            {
                size_t offset;

                for (offset = 0; offset < request->payload.cbc.dataLen; offset += US_TINYAES_BLOCK_SIZE)
                {
                    if (request->header.operation == usOp_ecb_enc)
                    {
                        AES_ECB_encrypt(&settings.userSessions[sessionIndex].ctx,
                                        response.payload.cbc.data + offset);
                    }
                    else
                    {
                        AES_ECB_decrypt(&settings.userSessions[sessionIndex].ctx,
                                        response.payload.cbc.data + offset);
                    }
                }
            }
            else if (request->header.operation == usOp_cbc_enc)
            {
                AES_CBC_encrypt_buffer(&settings.userSessions[sessionIndex].ctx,
                                       response.payload.cbc.data,
                                       request->payload.cbc.dataLen);
            }
            else if (request->header.operation == usOp_cbc_dec)
            {
                AES_CBC_decrypt_buffer(&settings.userSessions[sessionIndex].ctx,
                                       response.payload.cbc.data,
                                       request->payload.cbc.dataLen);
            }
            else
            {
                AES_CTR_xcrypt_buffer(&settings.userSessions[sessionIndex].ctx,
                                      response.payload.cbc.data,
                                      request->payload.cbc.dataLen);
            }

            response.header.status = usStatus_Success;
            response.header.length = sizeof(response.payload.cbc);
            response.payload.cbc.dataLen = request->payload.cbc.dataLen;
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;

        default:
            sendError(senderID, response.header.operation, usStatus_InvalidOperation);
            break;
    }
}

PRIVATE void sendError(uint8_t receiverID, uint16_t operation, uint8_t status)
{
    uint32_t sequenceNo;
    (void)sequenceNo;
    usResponsePackage response =
    {
        .header.operation = operation,
        .header.status = status,
        .header.length = 0
    };

    (void)Sys_SendMessage(receiverID, (uint8_t*)&response, sizeof(response), &sequenceNo);
}
