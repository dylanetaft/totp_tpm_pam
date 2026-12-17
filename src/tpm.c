#include "totp_tpm.h"
#include "totp_blob.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include <sodium.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tctildr.h>
#include <tss2/tss2_tpm2_types.h>

#define PARENT_UNIQUE_LEN 32

static const TPMA_OBJECT kParentAttrs =
    TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN |
    TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_NODA;

static const TPMA_OBJECT kChildAttrs = TPMA_OBJECT_SIGN_ENCRYPT | TPMA_OBJECT_FIXEDTPM |
                                       TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_USERWITHAUTH |
                                       TPMA_OBJECT_NODA;

static void fail_rc(const char *what, TSS2_RC rc) {
  fprintf(stderr, "totppam: %s failed: 0x%08x\n", what, (unsigned)rc);
}

static int rc_is_fmt1(TSS2_RC rc, TPM2_RC code) {
  return (rc & TPM2_RC_FMT1) && ((rc & 0x7fu) == (code & 0x7fu));
}

static int rc_is_missing_handle(TSS2_RC rc) {
  return rc_is_fmt1(rc, TPM2_RC_HANDLE);
}

int totp_tpm_device_ok(const char *device) {
  const char *rest;
  size_t digits = 0;

  if (device == NULL) {
    return 0;
  }
  if (strncmp(device, "/dev/tpmrm", 10) != 0) {
    return -1;
  }
  rest = device + 10;
  if (*rest == '\0') {
    return -1;
  }
  for (; *rest != '\0'; rest++) {
    if (*rest < '0' || *rest > '9' || digits == 4) {
      return -1;
    }
    digits++;
  }
  return 0;
}

static int owner_handle_ok(uint32_t handle) {
  if (handle == 0x81000001u) {
    fprintf(stderr, "totppam: refusing 0x81000001; that handle is the usual SRK\n");
    return 0;
  }
  if (handle < 0x81000000u || handle > 0x817fffffu) {
    fprintf(stderr, "totppam: parent handle 0x%08x is outside the owner persistent range\n", handle);
    return 0;
  }
  return 1;
}

static int ensure_sodium(void) {
  if (sodium_init() < 0) {
    fprintf(stderr, "totppam: sodium_init failed\n");
    return -1;
  }
  return 0;
}

static void set_owner_auth(ESYS_CONTEXT *ctx, const totp_tpm_auth *owner_auth) {
  TPM2B_AUTH auth;
  memset(&auth, 0, sizeof(auth));
  if (owner_auth != NULL && owner_auth->bytes != NULL && owner_auth->len > 0) {
    if (owner_auth->len > sizeof(auth.buffer)) {
      return;
    }
    auth.size = (UINT16)owner_auth->len;
    memcpy(auth.buffer, owner_auth->bytes, owner_auth->len);
  }
  Esys_TR_SetAuth(ctx, ESYS_TR_RH_OWNER, &auth);
  sodium_memzero(&auth, sizeof(auth));
}

static int auth_too_long(const totp_tpm_auth *owner_auth) {
  if (owner_auth != NULL && owner_auth->len > sizeof(((TPM2B_AUTH *)0)->buffer)) {
    fprintf(stderr, "totppam: owner authorization is longer than the TPM allows\n");
    return 1;
  }
  return 0;
}

static int tpm_random(ESYS_CONTEXT *ctx, uint8_t *dst, size_t len) {
  size_t got = 0;
  while (got < len) {
    size_t chunk = len - got;
    TPM2B_DIGEST *rnd = NULL;
    TSS2_RC rc;
    size_t n;
    UINT16 want;
    if (chunk > 32) {
      chunk = 32;
    }
    want = (UINT16)chunk;
    rc = Esys_GetRandom(ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, want, &rnd);
    if (rc != TSS2_RC_SUCCESS || rnd == NULL || rnd->size == 0) {
      if (rc != TSS2_RC_SUCCESS) {
        fail_rc("GetRandom", rc);
      } else {
        fprintf(stderr, "totppam: GetRandom returned no bytes\n");
      }
      if (rnd != NULL) {
        sodium_memzero(rnd->buffer, rnd->size);
        Esys_Free(rnd);
      }
      sodium_memzero(dst, len);
      return -1;
    }
    n = rnd->size;
    if (n > len - got) {
      n = len - got;
    }
    memcpy(dst + got, rnd->buffer, n);
    sodium_memzero(rnd->buffer, rnd->size);
    Esys_Free(rnd);
    got += n;
  }
  return 0;
}

static void close_tpm(ESYS_CONTEXT **ctx, TSS2_TCTI_CONTEXT **tcti) {
  if (ctx != NULL && *ctx != NULL) {
    Esys_Finalize(ctx);
  }
  if (tcti != NULL && *tcti != NULL) {
    /* Caller-supplied TCTI is not finalized by Esys_Finalize. */
    Tss2_TctiLdr_Finalize(tcti);
  }
}

static int open_tpm(ESYS_CONTEXT **ctx, TSS2_TCTI_CONTEXT **tcti, const totp_tpm_auth *owner_auth,
                    const char *tpm_device) {
  TSS2_TCTI_CONTEXT *loaded = NULL;
  struct stat st;
  TSS2_RC rc;

  *ctx = NULL;
  *tcti = NULL;
  if (tpm_device == NULL) {
    tpm_device = TOTP_TPM_DEFAULT_DEVICE;
  }
  if (totp_tpm_device_ok(tpm_device) != 0) {
    fprintf(stderr, "totppam: TPM device must be /dev/tpmrmN\n");
    return -1;
  }
  if (stat(tpm_device, &st) != 0 || !S_ISCHR(st.st_mode)) {
    fprintf(stderr, "totppam: TPM device %s is not a character device\n", tpm_device);
    return -1;
  }
  rc = Tss2_TctiLdr_Initialize_Ex("device", tpm_device, &loaded);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("TctiLdr_Initialize", rc);
    return -1;
  }
  rc = Esys_Initialize(ctx, loaded, NULL);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("Esys_Initialize", rc);
    fprintf(stderr, "totppam: is a TPM available to this process?\n");
    if (loaded != NULL) {
      Tss2_TctiLdr_Finalize(&loaded);
    }
    *ctx = NULL;
    return -1;
  }
  rc = Esys_Startup(*ctx, TPM2_SU_CLEAR);
  if (rc != TSS2_RC_SUCCESS && (rc & 0xffffu) != TPM2_RC_INITIALIZE) {
    fail_rc("Startup", rc);
    close_tpm(ctx, &loaded);
    return -1;
  }
  set_owner_auth(*ctx, owner_auth);
  *tcti = loaded;
  return 0;
}

static int parent_matches(const TPM2B_PUBLIC *pub) {
  const TPMT_PUBLIC *area;
  if (pub == NULL) {
    return 0;
  }
  area = &pub->publicArea;
  if (area->type != TPM2_ALG_ECC || area->nameAlg != TPM2_ALG_SHA256) {
    return 0;
  }
  if ((area->objectAttributes & kParentAttrs) != kParentAttrs) {
    return 0;
  }
  if (area->objectAttributes & TPMA_OBJECT_SIGN_ENCRYPT) {
    return 0;
  }
  if (area->parameters.eccDetail.symmetric.algorithm != TPM2_ALG_AES ||
      area->parameters.eccDetail.symmetric.keyBits.aes != 128 ||
      area->parameters.eccDetail.symmetric.mode.aes != TPM2_ALG_CFB ||
      area->parameters.eccDetail.scheme.scheme != TPM2_ALG_NULL ||
      area->parameters.eccDetail.curveID != TPM2_ECC_NIST_P256) {
    return 0;
  }
  return 1;
}

static int read_parent_public(ESYS_CONTEXT *ctx, ESYS_TR parent, TPM2B_PUBLIC **pub) {
  TSS2_RC rc = Esys_ReadPublic(ctx, parent, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, pub, NULL, NULL);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("ReadPublic", rc);
    return -1;
  }
  return 0;
}

static int create_parent(ESYS_CONTEXT *ctx, uint32_t handle, ESYS_TR *parent) {
  uint8_t unique[PARENT_UNIQUE_LEN];
  TPM2B_SENSITIVE_CREATE sensitive;
  TPM2B_PUBLIC in_public;
  TPM2B_DATA outside;
  TPML_PCR_SELECTION pcrs;
  ESYS_TR transient = ESYS_TR_NONE;
  ESYS_TR persistent = ESYS_TR_NONE;
  TSS2_RC rc;
  int ok = -1;

  memset(&sensitive, 0, sizeof(sensitive));
  memset(&in_public, 0, sizeof(in_public));
  memset(&outside, 0, sizeof(outside));
  memset(&pcrs, 0, sizeof(pcrs));
  memset(unique, 0, sizeof(unique));

  if (tpm_random(ctx, unique, sizeof(unique)) != 0) {
    goto out;
  }

  in_public.publicArea.type = TPM2_ALG_ECC;
  in_public.publicArea.nameAlg = TPM2_ALG_SHA256;
  in_public.publicArea.objectAttributes = kParentAttrs;
  in_public.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
  in_public.publicArea.parameters.eccDetail.symmetric.keyBits.aes = 128;
  in_public.publicArea.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
  in_public.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
  in_public.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P256;
  in_public.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
  in_public.publicArea.unique.ecc.x.size = PARENT_UNIQUE_LEN;
  memcpy(in_public.publicArea.unique.ecc.x.buffer, unique, sizeof(unique));

  rc = Esys_CreatePrimary(ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                          &sensitive, &in_public, &outside, &pcrs, &transient, NULL, NULL, NULL, NULL);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("CreatePrimary", rc);
    if (rc_is_fmt1(rc, TPM2_RC_AUTH_FAIL) || rc_is_fmt1(rc, TPM2_RC_BAD_AUTH)) {
      fprintf(stderr, "totppam: the owner hierarchy has an authorization value; pass -A\n");
    }
    goto out;
  }

  rc = Esys_EvictControl(ctx, ESYS_TR_RH_OWNER, transient, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                         handle, &persistent);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("EvictControl", rc);
    goto out;
  }
  *parent = persistent;
  ok = 0;

out:
  if (transient != ESYS_TR_NONE) {
    Esys_FlushContext(ctx, transient);
  }
  sodium_memzero(unique, sizeof(unique));
  sodium_memzero(&in_public, sizeof(in_public));
  return ok;
}

static int load_or_create_parent(ESYS_CONTEXT *ctx, uint32_t handle, ESYS_TR *parent) {
  TSS2_RC rc;
  TPM2B_PUBLIC *pub = NULL;
  int created = 0;

  *parent = ESYS_TR_NONE;
  rc = Esys_TR_FromTPMPublic(ctx, handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, parent);
  if (rc != TSS2_RC_SUCCESS) {
    *parent = ESYS_TR_NONE;
    if (!rc_is_missing_handle(rc)) {
      fail_rc("TR_FromTPMPublic", rc);
      return -1;
    }
    if (create_parent(ctx, handle, parent) != 0) {
      return -1;
    }
    created = 1;
  }

  if (read_parent_public(ctx, *parent, &pub) != 0) {
    if (created) {
      ESYS_TR gone = ESYS_TR_NONE;
      /* Evicting a persistent object closes its ESYS_TR. */
      Esys_EvictControl(ctx, ESYS_TR_RH_OWNER, *parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, handle,
                        &gone);
      *parent = ESYS_TR_NONE;
    } else {
      Esys_TR_Close(ctx, parent);
    }
    return -1;
  }
  if (!parent_matches(pub)) {
    fprintf(stderr, "totppam: handle 0x%08x is in use by a different object\n", handle);
    Esys_Free(pub);
    if (created) {
      ESYS_TR gone = ESYS_TR_NONE;
      Esys_EvictControl(ctx, ESYS_TR_RH_OWNER, *parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, handle,
                        &gone);
      *parent = ESYS_TR_NONE;
    } else {
      Esys_TR_Close(ctx, parent);
    }
    return -1;
  }
  Esys_Free(pub);
  return 0;
}

static int smoke_hmac(ESYS_CONTEXT *ctx, ESYS_TR parent, const TPM2B_PRIVATE *priv,
                      const TPM2B_PUBLIC *pub) {
  ESYS_TR child = ESYS_TR_NONE;
  TPM2B_MAX_BUFFER input;
  TPM2B_DIGEST *out = NULL;
  TSS2_RC rc;
  int ok = -1;

  memset(&input, 0, sizeof(input));
  input.size = 8;
  rc = Esys_Load(ctx, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, priv, pub, &child);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("Load", rc);
    return -1;
  }
  rc = Esys_HMAC(ctx, child, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &input, TPM2_ALG_SHA1, &out);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("HMAC", rc);
    goto out;
  }
  if (out == NULL || out->size != TPM2_SHA1_DIGEST_SIZE) {
    fprintf(stderr, "totppam: TPM HMAC returned an unexpected digest\n");
    goto out;
  }
  ok = 0;

out:
  if (out != NULL) {
    sodium_memzero(out->buffer, out->size);
    Esys_Free(out);
  }
  if (child != ESYS_TR_NONE) {
    Esys_FlushContext(ctx, child);
  }
  return ok;
}

int totp_tpm_generate(uint32_t parent_handle, const totp_tpm_auth *owner_auth, const char *tpm_device,
                      totp_blob *blob, totp_tpm_secret *secret) {
  ESYS_CONTEXT *ctx = NULL;
  TSS2_TCTI_CONTEXT *tcti = NULL;
  ESYS_TR parent = ESYS_TR_NONE;
  TPM2B_SENSITIVE_CREATE sensitive;
  TPM2B_PUBLIC in_public;
  TPM2B_DATA outside;
  TPML_PCR_SELECTION pcrs;
  TPM2B_PRIVATE *priv = NULL;
  TPM2B_PUBLIC *pub = NULL;
  TPM2B_NAME *parent_name = NULL;
  uint8_t *seed = NULL;
  TSS2_RC rc;
  int ok = -1;

  if (blob == NULL || secret == NULL) {
    return -1;
  }
  blob->bytes = NULL;
  blob->len = 0;
  secret->bytes = NULL;
  secret->len = 0;

  if (ensure_sodium() != 0 || !owner_handle_ok(parent_handle) || auth_too_long(owner_auth)) {
    return -1;
  }
  if (open_tpm(&ctx, &tcti, owner_auth, tpm_device) != 0) {
    return -1;
  }
  if (load_or_create_parent(ctx, parent_handle, &parent) != 0) {
    goto out;
  }

  seed = sodium_malloc(TOTP_TPM_SECRET_LEN);
  if (seed == NULL) {
    fprintf(stderr, "totppam: could not lock memory for the seed (check RLIMIT_MEMLOCK)\n");
    goto out;
  }
  if (tpm_random(ctx, seed, TOTP_TPM_SECRET_LEN) != 0) {
    goto out;
  }

  memset(&sensitive, 0, sizeof(sensitive));
  memset(&in_public, 0, sizeof(in_public));
  memset(&outside, 0, sizeof(outside));
  memset(&pcrs, 0, sizeof(pcrs));
  sensitive.sensitive.data.size = TOTP_TPM_SECRET_LEN;
  memcpy(sensitive.sensitive.data.buffer, seed, TOTP_TPM_SECRET_LEN);
  in_public.publicArea.type = TPM2_ALG_KEYEDHASH;
  in_public.publicArea.nameAlg = TPM2_ALG_SHA256;
  in_public.publicArea.objectAttributes = kChildAttrs;
  in_public.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_HMAC;
  in_public.publicArea.parameters.keyedHashDetail.scheme.details.hmac.hashAlg = TPM2_ALG_SHA1;

  rc = Esys_Create(ctx, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &sensitive, &in_public,
                   &outside, &pcrs, &priv, &pub, NULL, NULL, NULL);
  sodium_memzero(&sensitive, sizeof(sensitive));
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("Create", rc);
    goto out;
  }
  if (smoke_hmac(ctx, parent, priv, pub) != 0) {
    goto out;
  }

  rc = Esys_TR_GetName(ctx, parent, &parent_name);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("TR_GetName", rc);
    goto out;
  }
  if (totp_blob_encode(parent_handle, parent_name, pub, priv, &blob->bytes, &blob->len) != 0) {
    fprintf(stderr, "totppam: failed to encode the wrapped child\n");
    goto out;
  }

  secret->bytes = seed;
  secret->len = TOTP_TPM_SECRET_LEN;
  seed = NULL;
  ok = 0;

out:
  if (seed != NULL) {
    sodium_free(seed);
  }
  if (ok != 0) {
    totp_blob_free(blob);
  }
  if (priv != NULL) {
    sodium_memzero(priv->buffer, priv->size);
    Esys_Free(priv);
  }
  Esys_Free(pub);
  Esys_Free(parent_name);
  if (parent != ESYS_TR_NONE) {
    Esys_TR_Close(ctx, &parent);
  }
  close_tpm(&ctx, &tcti);
  return ok;
}

int totp_tpm_delete_parent(uint32_t parent_handle, const totp_tpm_auth *owner_auth, const char *tpm_device) {
  ESYS_CONTEXT *ctx = NULL;
  TSS2_TCTI_CONTEXT *tcti = NULL;
  ESYS_TR parent = ESYS_TR_NONE;
  ESYS_TR transient = ESYS_TR_NONE;
  TPM2B_PUBLIC *pub = NULL;
  TSS2_RC rc;
  int ok = -1;

  if (ensure_sodium() != 0 || !owner_handle_ok(parent_handle) || auth_too_long(owner_auth)) {
    return -1;
  }
  if (open_tpm(&ctx, &tcti, owner_auth, tpm_device) != 0) {
    return -1;
  }

  rc = Esys_TR_FromTPMPublic(ctx, parent_handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &parent);
  if (rc != TSS2_RC_SUCCESS) {
    parent = ESYS_TR_NONE;
    if (rc_is_missing_handle(rc)) {
      fprintf(stderr, "totppam: parent 0x%08x is already absent\n", parent_handle);
      ok = 0;
      goto out;
    }
    fail_rc("TR_FromTPMPublic", rc);
    goto out;
  }
  if (read_parent_public(ctx, parent, &pub) != 0) {
    goto out;
  }
  if (!parent_matches(pub)) {
    fprintf(stderr, "totppam: refusing to evict 0x%08x; it is not our storage parent\n", parent_handle);
    goto out;
  }

  rc = Esys_EvictControl(ctx, ESYS_TR_RH_OWNER, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                         parent_handle, &transient);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("EvictControl", rc);
    if (rc_is_fmt1(rc, TPM2_RC_AUTH_FAIL) || rc_is_fmt1(rc, TPM2_RC_BAD_AUTH)) {
      fprintf(stderr, "totppam: the owner hierarchy has an authorization value; pass -A\n");
    }
    goto out;
  }
  /*
   * Evicting a persistent object closes that ESYS_TR inside ESAPI and returns
   * ESYS_TR_NONE. Do not close or flush it again.
   */
  parent = ESYS_TR_NONE;
  fprintf(stderr, "totppam: evicted storage parent 0x%08x; existing wrapped blobs can no longer be loaded\n",
          parent_handle);
  ok = 0;

out:
  Esys_Free(pub);
  if (transient != ESYS_TR_NONE) {
    Esys_FlushContext(ctx, transient);
  }
  if (parent != ESYS_TR_NONE) {
    Esys_TR_Close(ctx, &parent);
  }
  close_tpm(&ctx, &tcti);
  return ok;
}

static int child_matches(const TPM2B_PUBLIC *pub) {
  const TPMT_PUBLIC *area;
  if (pub == NULL) {
    return 0;
  }
  area = &pub->publicArea;
  if (area->type != TPM2_ALG_KEYEDHASH || area->nameAlg != TPM2_ALG_SHA256) {
    return 0;
  }
  if (area->objectAttributes != kChildAttrs) {
    return 0;
  }
  if (area->parameters.keyedHashDetail.scheme.scheme != TPM2_ALG_HMAC ||
      area->parameters.keyedHashDetail.scheme.details.hmac.hashAlg != TPM2_ALG_SHA1) {
    return 0;
  }
  return 1;
}

static int name_eq(const TPM2B_NAME *a, const TPM2B_NAME *b) {
  if (a == NULL || b == NULL || a->size == 0 || a->size != b->size || a->size > sizeof(a->name)) {
    return 0;
  }
  return sodium_memcmp(a->name, b->name, a->size) == 0;
}

static int code_well_formed(const char *code) {
  int i;
  if (code == NULL) {
    return 0;
  }
  for (i = 0; i < TOTP_TPM_DIGITS; i++) {
    if (code[i] < '0' || code[i] > '9') {
      return 0;
    }
  }
  return code[i] == '\0';
}

static void format_code(uint32_t value, char out[TOTP_TPM_DIGITS + 1]) {
  uint32_t mod = 1;
  int i;
  for (i = 0; i < TOTP_TPM_DIGITS; i++) {
    mod *= 10u;
  }
  value %= mod;
  for (i = TOTP_TPM_DIGITS - 1; i >= 0; i--) {
    out[i] = (char)('0' + (value % 10u));
    value /= 10u;
  }
  out[TOTP_TPM_DIGITS] = '\0';
}

static int code_matches(const char *code, uint32_t value) {
  char expect[TOTP_TPM_DIGITS + 1];
  int match;

  format_code(value, expect);
  match = sodium_memcmp(code, expect, TOTP_TPM_DIGITS) == 0;
  sodium_memzero(expect, sizeof(expect));
  return match;
}

static uint32_t dynamic_truncate(const uint8_t *hmac, size_t len) {
  unsigned offset;
  uint32_t bin;
  uint32_t mod = 1;
  int i;

  offset = hmac[len - 1] & 0x0fu;
  bin = ((uint32_t)(hmac[offset] & 0x7fu) << 24) | ((uint32_t)hmac[offset + 1] << 16) |
        ((uint32_t)hmac[offset + 2] << 8) | (uint32_t)hmac[offset + 3];
  for (i = 0; i < TOTP_TPM_DIGITS; i++) {
    mod *= 10u;
  }
  return bin % mod;
}

static int current_counter(uint64_t *counter) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0) {
    fprintf(stderr, "totppam: cannot read the system clock\n");
    return -1;
  }
  *counter = (uint64_t)ts.tv_sec / TOTP_TPM_STEP;
  return 0;
}

static int hmac_counter(ESYS_CONTEXT *ctx, ESYS_TR child, uint64_t counter, uint8_t out[TPM2_SHA1_DIGEST_SIZE]) {
  TPM2B_MAX_BUFFER input;
  TPM2B_DIGEST *digest = NULL;
  TSS2_RC rc;
  int i;
  uint64_t value = counter;

  memset(&input, 0, sizeof(input));
  input.size = 8;
  for (i = 7; i >= 0; i--) {
    input.buffer[i] = (uint8_t)(value & 0xffu);
    value >>= 8;
  }
  rc = Esys_HMAC(ctx, child, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &input, TPM2_ALG_SHA1, &digest);
  sodium_memzero(&input, sizeof(input));
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("HMAC", rc);
    return -1;
  }
  if (digest == NULL || digest->size != TPM2_SHA1_DIGEST_SIZE) {
    fprintf(stderr, "totppam: TPM HMAC returned an unexpected digest\n");
    if (digest != NULL) {
      sodium_memzero(digest->buffer, digest->size);
      Esys_Free(digest);
    }
    return -1;
  }
  memcpy(out, digest->buffer, TPM2_SHA1_DIGEST_SIZE);
  sodium_memzero(digest->buffer, digest->size);
  Esys_Free(digest);
  return 0;
}

int totp_tpm_verify(const totp_blob_child *child, const char *code, const char *tpm_device) {
  ESYS_CONTEXT *ctx = NULL;
  TSS2_TCTI_CONTEXT *tcti = NULL;
  ESYS_TR parent = ESYS_TR_NONE;
  ESYS_TR loaded = ESYS_TR_NONE;
  TPM2B_NAME *live_name = NULL;
  uint64_t counter = 0;
  uint64_t slots[3];
  int nslots = 0;
  int matched = 0;
  int result = -1;
  int i;
  TSS2_RC rc;

  if (!code_well_formed(code)) {
    return 1;
  }
  if (child == NULL || ensure_sodium() != 0 || totp_tpm_device_ok(tpm_device) != 0) {
    return -1;
  }
  if (!owner_handle_ok(child->parent_handle)) {
    return -1;
  }
  if (!child_matches(&child->pub)) {
    fprintf(stderr, "totppam: wrapped child is not a TOTP HMAC key\n");
    return -1;
  }
  if (open_tpm(&ctx, &tcti, NULL, tpm_device) != 0) {
    return -1;
  }

  rc = Esys_TR_FromTPMPublic(ctx, child->parent_handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &parent);
  if (rc != TSS2_RC_SUCCESS) {
    parent = ESYS_TR_NONE;
    fail_rc("TR_FromTPMPublic", rc);
    goto out;
  }
  rc = Esys_TR_GetName(ctx, parent, &live_name);
  if (rc != TSS2_RC_SUCCESS) {
    fail_rc("TR_GetName", rc);
    goto out;
  }
  if (!name_eq(&child->parent_name, live_name)) {
    fprintf(stderr, "totppam: parent 0x%08x name does not match the blob\n", child->parent_handle);
    goto out;
  }
  rc = Esys_Load(ctx, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &child->priv, &child->pub, &loaded);
  if (rc != TSS2_RC_SUCCESS) {
    loaded = ESYS_TR_NONE;
    fail_rc("Load", rc);
    goto out;
  }
  if (current_counter(&counter) != 0) {
    goto out;
  }
  if (counter > 0) {
    slots[nslots++] = counter - 1;
  }
  slots[nslots++] = counter;
  slots[nslots++] = counter + 1;

  for (i = 0; i < nslots; i++) {
    uint8_t mac[TPM2_SHA1_DIGEST_SIZE];
    uint32_t value;
    if (hmac_counter(ctx, loaded, slots[i], mac) != 0) {
      sodium_memzero(mac, sizeof(mac));
      goto out;
    }
    value = dynamic_truncate(mac, sizeof(mac));
    sodium_memzero(mac, sizeof(mac));
    if (code_matches(code, value)) {
      matched = 1;
    }
  }
  result = matched ? 0 : 1;

out:
  Esys_Free(live_name);
  if (loaded != ESYS_TR_NONE) {
    Esys_FlushContext(ctx, loaded);
  }
  if (parent != ESYS_TR_NONE) {
    Esys_TR_Close(ctx, &parent);
  }
  close_tpm(&ctx, &tcti);
  return result;
}

void totp_tpm_secret_free(totp_tpm_secret *secret) {
  if (secret == NULL || secret->bytes == NULL) {
    return;
  }
  sodium_free(secret->bytes);
  secret->bytes = NULL;
  secret->len = 0;
}
