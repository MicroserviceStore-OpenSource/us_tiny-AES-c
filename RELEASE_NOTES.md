# tiny-AES Microservice 1.0

## Analyse

### License Check

The upstream README places all material in this repository in the public domain. There is no LICENSE file.

### Required Resources

No Required Resource.

### Design Decisions

Implemented from the analysis. AES-128 with ECB, CBC, and CTR. AES-192 and AES-256 are off. No padding. ECB and CBC lengths are a multiple of 16 bytes.

## Test Environment

- Simulator: `make CONFIG=sim simulator`. Pass is `usTest : SUCCESS`.
- The test checks one NIST SP 800-38A block for each enabled mode.

| Core | Result |
|------|--------|
| Cortex-M0+ | pass |
| Cortex-M4 | pass |
| Cortex-M33 | pass |
| ESP32-C6 | pass |
