#ifndef TOTP_TPM_H
#define TOTP_TPM_H

#include "totp_blob.h"

#include <stddef.h>
#include <stdint.h>

/**
 * @file totp_tpm.h
 * @brief TPM storage parent and non-exportable TOTP HMAC children.
 *
 * Uses the TPM ESAPI (`libtss2-esys`), not FAPI. FAPI has no HMAC, and its
 * unseal path would return the seed. One persistent ECC P-256 storage primary
 * wraps many HMAC children. The parent's template unique is random and is not
 * written to disk, so evicting the parent revokes every child. The owner
 * hierarchy is never cleared.
 *
 * The raw seed leaves the TPM only once, from totp_tpm_generate(). After that
 * the wrapped blob can be loaded and used for HMAC, but the seed cannot be
 * read back.
 */

#define TOTP_TPM_SECRET_LEN 20
#define TOTP_TPM_DIGITS 6
#define TOTP_TPM_STEP 30
/** Persistent owner-hierarchy handle for the storage parent. Not the SRK. */
#define TOTP_TPM_DEFAULT_PARENT 0x81000020u
/**
 * In-kernel resource manager. Not `/dev/tpm0`, which is exclusive raw access.
 * NULL device arguments use this node.
 */
#define TOTP_TPM_DEFAULT_DEVICE "/dev/tpmrm0"
/** Blob file in the authenticating user's home directory. Not the seed. */
#define TOTP_TPM_BLOB_NAME ".totp_tpm_pam"

/**
 * Owner-hierarchy authorization, if one is set.
 * This is not a storage identifier and is not stored in the blob.
 */
typedef struct totp_tpm_auth {
  const uint8_t *bytes;
  size_t len;
} totp_tpm_auth;

/** Seed returned once by totp_tpm_generate(). Wipe with totp_tpm_secret_free(). */
typedef struct totp_tpm_secret {
  uint8_t *bytes;
  size_t len;
} totp_tpm_secret;

/**
 * @brief Accept a TPM device path.
 *
 * NULL selects `/dev/tpmrm0`. Otherwise the path must be `/dev/tpmrmN`.
 * `/dev/tpmN` is refused: that node is exclusive raw access.
 *
 * @return 0 if acceptable, -1 otherwise.
 */
int totp_tpm_device_ok(const char *device);

/**
 * @brief Ensure the storage parent exists and wrap a new TOTP seed.
 *
 * Creates an ECC P-256 storage primary at @p parent_handle if that handle is
 * empty. Refuses `0x81000001` (the usual SRK) and any handle outside the owner
 * persistent range. The child is a KEYEDHASH HMAC-SHA1 object with sign,
 * fixedTPM, fixedParent, userWithAuth, and noDA. It is not persisted.
 *
 * @p blob is the wrapped public and private areas, not the seed. @p secret is
 * the seed, returned once so the caller can show a QR code. On failure neither
 * out-parameter is live.
 *
 * @param parent_handle Persistent handle for the storage parent.
 * @param owner_auth Owner authorization, or NULL if the hierarchy has none.
 * @param tpm_device NULL for `/dev/tpmrm0`, or a path accepted by totp_tpm_device_ok().
 * @param blob Receives the wrapped child. Free with totp_blob_free().
 * @param secret Receives the seed. Free with totp_tpm_secret_free().
 * @return 0 on success, -1 on failure.
 */
int totp_tpm_generate(uint32_t parent_handle, const totp_tpm_auth *owner_auth, const char *tpm_device,
                      totp_blob *blob, totp_tpm_secret *secret);

/**
 * @brief Evict the persistent storage parent.
 *
 * EvictControl only. Does not clear the owner hierarchy. Existing blobs can no
 * longer be loaded, because the parent unique is not stored anywhere else.
 * Refuses to evict a handle occupied by a different object. Returns 0 if the
 * handle is already empty.
 *
 * @param tpm_device NULL for `/dev/tpmrm0`, or a path accepted by totp_tpm_device_ok().
 * @return 0 on success, -1 on failure.
 */
int totp_tpm_delete_parent(uint32_t parent_handle, const totp_tpm_auth *owner_auth, const char *tpm_device);

/**
 * @brief Check a user code against a wrapped child.
 *
 * Does not create a parent and does not return the seed. Loads the parent
 * named in the blob, checks that name, and HMACs the time counter. Accepts
 * the current step and one step on either side. A code that is not exactly 6
 * digits is a mismatch and does not touch the TPM.
 *
 * Owner-hierarchy authorization is not required. Creating or evicting the
 * parent still is, if one is set.
 *
 * @param tpm_device NULL for `/dev/tpmrm0`, or a path accepted by totp_tpm_device_ok().
 * @return 0 on match, 1 on mismatch, -1 on error.
 */
int totp_tpm_verify(const totp_blob_child *child, const char *code, const char *tpm_device);

/** @brief Wipe and release a seed from totp_tpm_generate(). */
void totp_tpm_secret_free(totp_tpm_secret *secret);

#endif
