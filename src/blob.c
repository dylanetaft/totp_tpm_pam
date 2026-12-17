#include "totp_blob.h"

#include "totp_tpm.h"

#include <stdlib.h>
#include <string.h>

#include <sodium.h>
#include <tss2/tss2_mu.h>

static int put_u8(uint8_t *buf, size_t cap, size_t *off, uint8_t v) {
  if (*off >= cap) {
    return -1;
  }
  buf[(*off)++] = v;
  return 0;
}

static int put_u16(uint8_t *buf, size_t cap, size_t *off, uint16_t v) {
  if (put_u8(buf, cap, off, (uint8_t)(v >> 8)) != 0) {
    return -1;
  }
  return put_u8(buf, cap, off, (uint8_t)v);
}

static int put_u32(uint8_t *buf, size_t cap, size_t *off, uint32_t v) {
  if (put_u16(buf, cap, off, (uint16_t)(v >> 16)) != 0) {
    return -1;
  }
  return put_u16(buf, cap, off, (uint16_t)v);
}

int totp_blob_encode(uint32_t parent_handle, const TPM2B_NAME *parent_name, const TPM2B_PUBLIC *pub,
                     const TPM2B_PRIVATE *priv, uint8_t **out, size_t *out_len) {
  uint8_t buf[4096];
  size_t off = 0;
  TSS2_RC rc;
  uint8_t *copy;

  if (parent_name == NULL || pub == NULL || priv == NULL || out == NULL || out_len == NULL) {
    return -1;
  }
  if (parent_name->size == 0 || parent_name->size > sizeof(parent_name->name)) {
    return -1;
  }

  memset(buf, 0, sizeof(buf));
  if (put_u8(buf, sizeof(buf), &off, (uint8_t)TOTP_BLOB_MAGIC[0]) != 0 ||
      put_u8(buf, sizeof(buf), &off, (uint8_t)TOTP_BLOB_MAGIC[1]) != 0 ||
      put_u8(buf, sizeof(buf), &off, (uint8_t)TOTP_BLOB_MAGIC[2]) != 0 ||
      put_u8(buf, sizeof(buf), &off, (uint8_t)TOTP_BLOB_MAGIC[3]) != 0 ||
      put_u8(buf, sizeof(buf), &off, TOTP_BLOB_VERSION) != 0 ||
      put_u8(buf, sizeof(buf), &off, TOTP_TPM_DIGITS) != 0 ||
      put_u8(buf, sizeof(buf), &off, TOTP_TPM_STEP) != 0 ||
      put_u8(buf, sizeof(buf), &off, 0) != 0 ||
      put_u16(buf, sizeof(buf), &off, TPM2_ALG_SHA1) != 0 ||
      put_u32(buf, sizeof(buf), &off, parent_handle) != 0 ||
      put_u16(buf, sizeof(buf), &off, parent_name->size) != 0) {
    sodium_memzero(buf, sizeof(buf));
    return -1;
  }
  if (off + parent_name->size > sizeof(buf)) {
    sodium_memzero(buf, sizeof(buf));
    return -1;
  }
  memcpy(buf + off, parent_name->name, parent_name->size);
  off += parent_name->size;

  rc = Tss2_MU_TPM2B_PUBLIC_Marshal(pub, buf, sizeof(buf), &off);
  if (rc != TSS2_RC_SUCCESS) {
    sodium_memzero(buf, sizeof(buf));
    return -1;
  }
  rc = Tss2_MU_TPM2B_PRIVATE_Marshal(priv, buf, sizeof(buf), &off);
  if (rc != TSS2_RC_SUCCESS) {
    sodium_memzero(buf, sizeof(buf));
    return -1;
  }

  copy = malloc(off);
  if (copy == NULL) {
    sodium_memzero(buf, sizeof(buf));
    return -1;
  }
  memcpy(copy, buf, off);
  sodium_memzero(buf, sizeof(buf));
  *out = copy;
  *out_len = off;
  return 0;
}

static int get_u8(const uint8_t *buf, size_t len, size_t *off, uint8_t *v) {
  if (*off >= len) {
    return -1;
  }
  *v = buf[(*off)++];
  return 0;
}

static int get_u16(const uint8_t *buf, size_t len, size_t *off, uint16_t *v) {
  uint8_t hi;
  uint8_t lo;
  if (get_u8(buf, len, off, &hi) != 0 || get_u8(buf, len, off, &lo) != 0) {
    return -1;
  }
  *v = (uint16_t)(((uint16_t)hi << 8) | lo);
  return 0;
}

static int get_u32(const uint8_t *buf, size_t len, size_t *off, uint32_t *v) {
  uint16_t hi;
  uint16_t lo;
  if (get_u16(buf, len, off, &hi) != 0 || get_u16(buf, len, off, &lo) != 0) {
    return -1;
  }
  *v = ((uint32_t)hi << 16) | lo;
  return 0;
}

static int persistent_handle_ok(uint32_t handle) {
  if (handle == 0x81000001u || handle < 0x81000000u || handle > 0x817fffffu) {
    return 0;
  }
  return 1;
}

int totp_blob_decode(const uint8_t *bytes, size_t len, totp_blob_child **out) {
  totp_blob_child *child;
  size_t off = 0;
  uint8_t magic[4];
  uint8_t version;
  uint8_t digits;
  uint8_t step;
  uint8_t reserved;
  uint16_t hash;
  uint16_t name_len;
  uint32_t handle;
  TSS2_RC rc;
  int i;

  if (out == NULL) {
    return -1;
  }
  *out = NULL;
  if (bytes == NULL || len < 16) {
    return -1;
  }
  child = calloc(1, sizeof(*child));
  if (child == NULL) {
    return -1;
  }
  for (i = 0; i < 4; i++) {
    if (get_u8(bytes, len, &off, &magic[i]) != 0) {
      goto bad;
    }
  }
  if (memcmp(magic, TOTP_BLOB_MAGIC, 4) != 0 || get_u8(bytes, len, &off, &version) != 0 ||
      get_u8(bytes, len, &off, &digits) != 0 || get_u8(bytes, len, &off, &step) != 0 ||
      get_u8(bytes, len, &off, &reserved) != 0 || get_u16(bytes, len, &off, &hash) != 0 ||
      get_u32(bytes, len, &off, &handle) != 0 || get_u16(bytes, len, &off, &name_len) != 0) {
    goto bad;
  }
  if (version != TOTP_BLOB_VERSION || digits != TOTP_TPM_DIGITS || step != TOTP_TPM_STEP || reserved != 0 ||
      hash != TPM2_ALG_SHA1 || !persistent_handle_ok(handle)) {
    goto bad;
  }
  if (name_len == 0 || name_len > sizeof(child->parent_name.name) || off + name_len > len) {
    goto bad;
  }
  memcpy(child->parent_name.name, bytes + off, name_len);
  child->parent_name.size = name_len;
  child->parent_handle = handle;
  off += name_len;

  rc = Tss2_MU_TPM2B_PUBLIC_Unmarshal(bytes, len, &off, &child->pub);
  if (rc != TSS2_RC_SUCCESS) {
    goto bad;
  }
  rc = Tss2_MU_TPM2B_PRIVATE_Unmarshal(bytes, len, &off, &child->priv);
  if (rc != TSS2_RC_SUCCESS || off != len) {
    goto bad;
  }
  *out = child;
  return 0;

bad:
  totp_blob_child_free(child);
  return -1;
}

void totp_blob_child_free(totp_blob_child *child) {
  if (child == NULL) {
    return;
  }
  sodium_memzero(child, sizeof(*child));
  free(child);
}

void totp_blob_free(totp_blob *blob) {
  if (blob == NULL || blob->bytes == NULL) {
    return;
  }
  sodium_memzero(blob->bytes, blob->len);
  free(blob->bytes);
  blob->bytes = NULL;
  blob->len = 0;
}
