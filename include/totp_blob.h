#ifndef TOTP_BLOB_H
#define TOTP_BLOB_H

#include <stddef.h>
#include <stdint.h>

#include <tss2/tss2_tpm2_types.h>

/**
 * @file totp_blob.h
 * @brief Marshal a TPM-wrapped TOTP child. This module does not talk to the TPM.
 *
 * Layout, stored as one base64 line:
 *   - 0, 4 bytes: magic "TTPM"
 *   - 4, 1 byte: version
 *   - 5, 1 byte: digits
 *   - 6, 1 byte: step seconds
 *   - 7, 1 byte: reserved
 *   - 8, 2 bytes: hash algorithm, big-endian (TPM2_ALG_SHA1)
 *   - 10, 4 bytes: parent persistent handle, big-endian
 *   - 14, 2 bytes: parent name length, big-endian
 *   - 16, N bytes: parent name
 *   - then Tss2_MU_TPM2B_PUBLIC
 *   - then Tss2_MU_TPM2B_PRIVATE
 *
 * The private area is wrapped to the storage parent. It is not the seed.
 */

#define TOTP_BLOB_MAGIC "TTPM"
#define TOTP_BLOB_VERSION 1

/** Wrapped child. bytes is not the seed. Release with totp_blob_free(). */
typedef struct totp_blob {
  uint8_t *bytes;
  size_t len;
} totp_blob;

/**
 * Decoded child. The private area is still wrapped. Release with
 * totp_blob_child_free().
 */
typedef struct totp_blob_child {
  uint32_t parent_handle;
  TPM2B_NAME parent_name;
  TPM2B_PUBLIC pub;
  TPM2B_PRIVATE priv;
} totp_blob_child;

/**
 * @brief Marshal a wrapped HMAC child.
 *
 * Copies the parent handle, parent name, and the public and private areas
 * returned by TPM2_Create. Does not call the TPM. The private area stays
 * wrapped to that parent; this cannot recover the seed.
 *
 * @return 0 on success, -1 on failure. On success @p out is malloc'd.
 */
int totp_blob_encode(uint32_t parent_handle, const TPM2B_NAME *parent_name, const TPM2B_PUBLIC *pub,
                     const TPM2B_PRIVATE *priv, uint8_t **out, size_t *out_len);

/**
 * @brief Parse a wrapped child produced by totp_blob_encode().
 *
 * Requires version 1, 6 digits, a 30-second step, and SHA1. Rejects a short or
 * trailing partial structure. Does not call the TPM.
 *
 * @return 0 on success, -1 on failure. On success @p out is malloc'd.
 *         Free with totp_blob_child_free().
 */
int totp_blob_decode(const uint8_t *bytes, size_t len, totp_blob_child **out);

/** @brief Wipe and release a wrapped blob. */
void totp_blob_free(totp_blob *blob);

/** @brief Wipe and release a decoded child. */
void totp_blob_child_free(totp_blob_child *child);

#endif
