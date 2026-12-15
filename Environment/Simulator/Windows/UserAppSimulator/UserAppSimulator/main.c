/* Enable log levels */
#define LOG_INFO_ENABLED        1
#define LOG_WARNING_ENABLED     1
#define LOG_ERROR_ENABLED       1
#include "SysCall.h"

#include "us-TinyAES.h"

int main(void)
{
    SysStatus retVal;
    bool testPass = true;

    LOG_PRINTF(" > Container : Microservice Test User App");

    SYS_INITIALISE_IPC_MESSAGEBOX(retVal, 4);

    retVal = us_TinyAES_Initialise();
    if (retVal != SysStatus_Success)
    {
        if (retVal == SysStatus_NotFound)
        {
            LOG_PRINTF(" > us_TinyAES does not exists.");
        }
        else
        {
            LOG_PRINTF(" > us_TinyAES_Initialise failed with error %d. Exiting User Application...", retVal);
        }
        Sys_Exit();
    }

    /* NIST SP 800-38A AES-128 ECB, CBC, and CTR, one block each. */
    {
        us_TinyAES_ctx ctx;
        uint8_t status;
        uint8_t key[US_TINYAES_KEY_SIZE] =
        {
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
        };
        uint8_t iv[US_TINYAES_BLOCK_SIZE] =
        {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
        };
        uint8_t ctr[US_TINYAES_BLOCK_SIZE] =
        {
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
            0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
        };
        uint8_t plain[US_TINYAES_BLOCK_SIZE] =
        {
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
            0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a
        };
        uint8_t ecbExpected[US_TINYAES_BLOCK_SIZE] =
        {
            0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60,
            0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66, 0xef, 0x97
        };
        uint8_t cbcExpected[US_TINYAES_BLOCK_SIZE] =
        {
            0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
            0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d
        };
        uint8_t ctrExpected[US_TINYAES_BLOCK_SIZE] =
        {
            0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
            0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce
        };
        uint8_t buffer[US_TINYAES_BLOCK_SIZE];
        uint32_t i;

        status = us_TinyAES_init_ctx_iv(&ctx, key, iv);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            buffer[i] = plain[i];
        }
        status |= us_TinyAES_ECB_encrypt(&ctx, buffer, US_TINYAES_BLOCK_SIZE);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            if (buffer[i] != ecbExpected[i])
            {
                LOG_PRINTF(" > ECB mismatch at %d", i);
                testPass = false;
                break;
            }
        }
        status |= us_TinyAES_ECB_decrypt(&ctx, buffer, US_TINYAES_BLOCK_SIZE);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            if (buffer[i] != plain[i])
            {
                LOG_PRINTF(" > ECB decrypt mismatch at %d", i);
                testPass = false;
                break;
            }
        }
        (void)us_TinyAES_deinit_ctx(&ctx);

        status |= us_TinyAES_init_ctx_iv(&ctx, key, iv);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            buffer[i] = plain[i];
        }
        status |= us_TinyAES_CBC_encrypt_buffer(&ctx, buffer, US_TINYAES_BLOCK_SIZE);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            if (buffer[i] != cbcExpected[i])
            {
                LOG_PRINTF(" > CBC mismatch at %d", i);
                testPass = false;
                break;
            }
        }
        (void)us_TinyAES_deinit_ctx(&ctx);
        status |= us_TinyAES_init_ctx_iv(&ctx, key, iv);
        status |= us_TinyAES_CBC_decrypt_buffer(&ctx, buffer, US_TINYAES_BLOCK_SIZE);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            if (buffer[i] != plain[i])
            {
                LOG_PRINTF(" > CBC decrypt mismatch at %d", i);
                testPass = false;
                break;
            }
        }
        (void)us_TinyAES_deinit_ctx(&ctx);

        status |= us_TinyAES_init_ctx_iv(&ctx, key, ctr);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            buffer[i] = plain[i];
        }
        status |= us_TinyAES_CTR_xcrypt_buffer(&ctx, buffer, US_TINYAES_BLOCK_SIZE);
        for (i = 0; i < US_TINYAES_BLOCK_SIZE; i++)
        {
            if (buffer[i] != ctrExpected[i])
            {
                LOG_PRINTF(" > CTR mismatch at %d", i);
                testPass = false;
                break;
            }
        }
        (void)us_TinyAES_deinit_ctx(&ctx);

        if (status != usStatus_Success)
        {
            LOG_PRINTF(" > tiny-AES call failed: %d", status);
            testPass = false;
        }
    }

    LOG_PRINTF(" > usTest : %s", testPass ? "SUCCESS" : "FAIL");
    /* Exit Container */
    Sys_Exit();

    return 0;
}
