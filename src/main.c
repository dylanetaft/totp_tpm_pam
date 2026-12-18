#include "totp_tpm.h"
#include "base32.h"
#include "totp_qr.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <sodium.h>

#define TOTP_TPM_MAX_AUTH 64

static void usage(FILE *fp) {
  fprintf(fp,
          "Usage: totppam -g FILE [options]\n"
          "       totppam --delete-parent [options]\n"
          "\n"
          "  -g, --generate FILE       Create a wrapped TOTP child and show a one-shot QR\n"
          "      --delete-parent       Evict the storage parent. Existing blobs stop loading.\n"
          "  -l, --label LABEL         otpauth label (default: user@host)\n"
          "  -i, --issuer ISSUER       otpauth issuer (default: hostname)\n"
          "  -P, --parent-handle HEX   Persistent parent handle (default 0x%08x)\n"
          "  -T, --tpm-device PATH     Kernel resource manager /dev/tpmrmN (default: /dev/tpmrm0)\n"
          "  -A, --owner-auth-file F   Owner hierarchy authorization, if one is set\n"
          "  -h, --help\n"
          "\n"
          "FILE is one base64 line: the child wrapped by this TPM. It is created mode\n"
          "0600 and does not contain the seed. The QR code and the base32 secret are\n"
          "written to stdout. Do not run generate where a session transcript can see\n"
          "that output.\n"
          "\n"
          "PAM module pam_totp_tpm.so reads ~/" TOTP_TPM_BLOB_NAME " for the user being\n"
          "authenticated. The only argument is device=/dev/tpmrmN. /dev/tpmN is refused.\n"
          "A missing blob fails.\n"
          "Install the module by absolute path; PAM does not search /usr/local.\n",
          TOTP_TPM_DEFAULT_PARENT);
}

static int parse_handle(const char *text, uint32_t *handle) {
  char *end = NULL;
  unsigned long value;
  errno = 0;
  value = strtoul(text, &end, 0);
  if (errno != 0 || end == text || *end != '\0' || value > 0xfffffffful) {
    fprintf(stderr, "totppam: invalid parent handle \"%s\"\n", text);
    return -1;
  }
  *handle = (uint32_t)value;
  return 0;
}

static int default_label(char *label, size_t label_len, char *issuer, size_t issuer_len) {
  const struct passwd *pw = getpwuid(getuid());
  const char *user = (pw != NULL && pw->pw_name != NULL) ? pw->pw_name : "user";
  char host[256];

  if (gethostname(host, sizeof(host)) != 0) {
    strcpy(host, "localhost");
  }
  host[sizeof(host) - 1] = '\0';
  if (snprintf(issuer, issuer_len, "%s", host) >= (int)issuer_len) {
    return -1;
  }
  if (snprintf(label, label_len, "%s@%s", user, host) >= (int)label_len) {
    return -1;
  }
  return 0;
}

static int url_encode(const char *in, char *out, size_t out_len) {
  static const char hex[] = "0123456789ABCDEF";
  size_t o = 0;
  for (; *in != '\0'; in++) {
    unsigned char c = (unsigned char)*in;
    int plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                c == '.' || c == '_' || c == '~';
    if (plain) {
      if (o + 1 >= out_len) {
        return -1;
      }
      out[o++] = (char)c;
    } else {
      if (o + 3 >= out_len) {
        return -1;
      }
      out[o++] = '%';
      out[o++] = hex[c >> 4];
      out[o++] = hex[c & 0x0f];
    }
  }
  out[o] = '\0';
  return 0;
}

static int build_url(const char *label, const char *issuer, const char *base32, char *url, size_t url_len) {
  char enc_label[384];
  char enc_issuer[384];
  int n;

  if (url_encode(label, enc_label, sizeof(enc_label)) != 0 ||
      url_encode(issuer, enc_issuer, sizeof(enc_issuer)) != 0) {
    return -1;
  }
  n = snprintf(url, url_len, "otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
               enc_label, base32, enc_issuer, TOTP_TPM_DIGITS, TOTP_TPM_STEP);
  if (n < 0 || (size_t)n >= url_len) {
    return -1;
  }
  return 0;
}

static int read_auth_file(const char *path, uint8_t **out, size_t *out_len) {
  FILE *fp;
  uint8_t buf[TOTP_TPM_MAX_AUTH + 2];
  size_t n;
  uint8_t *copy;

  fp = fopen(path, "r");
  if (fp == NULL) {
    fprintf(stderr, "totppam: cannot open owner auth file: %s\n", strerror(errno));
    return -1;
  }
  n = fread(buf, 1, sizeof(buf), fp);
  if (ferror(fp)) {
    fprintf(stderr, "totppam: cannot read owner auth file\n");
    sodium_memzero(buf, sizeof(buf));
    fclose(fp);
    return -1;
  }
  if (!feof(fp)) {
    fprintf(stderr, "totppam: owner authorization is longer than the TPM allows\n");
    sodium_memzero(buf, sizeof(buf));
    fclose(fp);
    return -1;
  }
  fclose(fp);
  if (n > 0 && buf[n - 1] == '\n') {
    n--;
  }
  copy = sodium_malloc(n > 0 ? n : 1);
  if (copy == NULL) {
    fprintf(stderr, "totppam: could not lock memory for the owner authorization\n");
    sodium_memzero(buf, sizeof(buf));
    return -1;
  }
  if (n > 0) {
    memcpy(copy, buf, n);
  }
  sodium_memzero(buf, sizeof(buf));
  *out = copy;
  *out_len = n;
  return 0;
}

static int write_all(int fd, const char *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    if (n == 0) {
      errno = EIO;
      return -1;
    }
    off += (size_t)n;
  }
  return 0;
}

static int write_base64_file(const char *path, const totp_blob *blob) {
  size_t b64_len = sodium_base64_encoded_len(blob->len, sodium_base64_VARIANT_ORIGINAL);
  char *b64 = malloc(b64_len);
  mode_t old_umask;
  int fd = -1;
  int rc = -1;

  if (b64 == NULL) {
    fprintf(stderr, "totppam: out of memory\n");
    return -1;
  }
  if (sodium_bin2base64(b64, b64_len, blob->bytes, blob->len, sodium_base64_VARIANT_ORIGINAL) == NULL) {
    fprintf(stderr, "totppam: base64 encoding failed\n");
    goto out;
  }

  old_umask = umask(077);
  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
  umask(old_umask);
  if (fd < 0) {
    fprintf(stderr, "totppam: cannot write %s: %s\n", path, strerror(errno));
    goto out;
  }
  if (fchmod(fd, 0600) != 0) {
    fprintf(stderr, "totppam: cannot set mode 0600 on %s: %s\n", path, strerror(errno));
    goto out;
  }
  if (write_all(fd, b64, strlen(b64)) != 0 || write_all(fd, "\n", 1) != 0 || fsync(fd) != 0) {
    fprintf(stderr, "totppam: cannot write %s: %s\n", path, strerror(errno));
    goto out;
  }
  rc = 0;

out:
  if (fd >= 0 && close(fd) != 0 && rc == 0) {
    fprintf(stderr, "totppam: cannot write %s: %s\n", path, strerror(errno));
    rc = -1;
  }
  sodium_memzero(b64, b64_len);
  free(b64);
  return rc;
}

static int show_enroll(const char *label, const char *issuer, const totp_tpm_secret *secret) {
  char base32[BASE32_LEN(TOTP_TPM_SECRET_LEN) + 1] = {0};
  char *url;
  int qr_ok;

  base32_encode(secret->bytes, secret->len, (unsigned char *)base32);

  url = sodium_malloc(1024);
  if (url == NULL) {
    sodium_memzero(base32, sizeof(base32));
    fprintf(stderr, "totppam: could not lock memory for the enrollment URL\n");
    return -1;
  }
  if (build_url(label, issuer, base32, url, 1024) != 0) {
    sodium_free(url);
    sodium_memzero(base32, sizeof(base32));
    fprintf(stderr, "totppam: enrollment URL is too long\n");
    return -1;
  }

  fputs("Scan this code with an authenticator app. It is shown once.\n"
        "The wrapped blob file does not contain this secret.\n\n",
        stdout);
  qr_ok = totp_qr_display(stdout, url);
  sodium_free(url);
  if (qr_ok != 0) {
    fputs("Could not draw a QR code. Type the secret into the app instead.\n", stdout);
  }
  fprintf(stdout, "\nYour new secret key is: %s\n", base32);
  fflush(stdout);
  sodium_memzero(base32, sizeof(base32));
  return 0;
}

static int cmd_generate(const char *path, uint32_t handle, const totp_tpm_auth *auth, const char *tpm_device,
                        const char *label, const char *issuer) {
  totp_blob blob = {0};
  totp_tpm_secret secret = {0};
  int rc = 1;

  if (totp_tpm_generate(handle, auth, tpm_device, &blob, &secret) != 0) {
    goto out;
  }
  if (show_enroll(label, issuer, &secret) != 0) {
    goto out;
  }
  totp_tpm_secret_free(&secret);
  if (write_base64_file(path, &blob) != 0) {
    fprintf(stderr, "totppam: the secret was shown, but the wrapped blob was not saved; enroll again\n");
    goto out;
  }
  fprintf(stderr, "totppam: wrote wrapped blob to %s\n", path);
  rc = 0;

out:
  totp_tpm_secret_free(&secret);
  totp_blob_free(&blob);
  return rc;
}

int main(int argc, char **argv) {
  static const struct option options[] = {
      {"generate", required_argument, NULL, 'g'},
      {"delete-parent", no_argument, NULL, 1},
      {"label", required_argument, NULL, 'l'},
      {"issuer", required_argument, NULL, 'i'},
      {"parent-handle", required_argument, NULL, 'P'},
      {"tpm-device", required_argument, NULL, 'T'},
      {"owner-auth-file", required_argument, NULL, 'A'},
      {"help", no_argument, NULL, 'h'},
      {0, 0, 0, 0},
  };
  int generate = 0;
  int delete_parent = 0;
  const char *output_path = NULL;
  uint32_t handle = TOTP_TPM_DEFAULT_PARENT;
  char label_buf[256];
  char issuer_buf[256];
  const char *label = NULL;
  const char *issuer = NULL;
  const char *auth_path = NULL;
  const char *tpm_device = NULL;
  uint8_t *auth_bytes = NULL;
  size_t auth_len = 0;
  totp_tpm_auth auth = {0};
  int opt;
  int rc = 1;

  if (sodium_init() < 0) {
    fprintf(stderr, "totppam: sodium_init failed\n");
    return 1;
  }

  while ((opt = getopt_long(argc, argv, "g:l:i:P:A:T:h", options, NULL)) != -1) {
    switch (opt) {
    case 'g':
      generate = 1;
      output_path = optarg;
      break;
    case 1:
      delete_parent = 1;
      break;
    case 'l':
      label = optarg;
      break;
    case 'i':
      issuer = optarg;
      break;
    case 'P':
      if (parse_handle(optarg, &handle) != 0) {
        return 1;
      }
      break;
    case 'A':
      auth_path = optarg;
      break;
    case 'T':
      tpm_device = optarg;
      break;
    case 'h':
      usage(stdout);
      return 0;
    default:
      usage(stderr);
      return 1;
    }
  }
  if (optind != argc || generate == delete_parent) {
    usage(stderr);
    return 1;
  }
  if (default_label(label_buf, sizeof(label_buf), issuer_buf, sizeof(issuer_buf)) != 0) {
    fprintf(stderr, "totppam: hostname is too long\n");
    return 1;
  }
  if (label == NULL) {
    label = label_buf;
  }
  if (issuer == NULL) {
    issuer = issuer_buf;
  }
  if (totp_tpm_device_ok(tpm_device) != 0) {
    fprintf(stderr, "totppam: TPM device must be /dev/tpmrmN\n");
    return 1;
  }
  if (auth_path != NULL) {
    if (read_auth_file(auth_path, &auth_bytes, &auth_len) != 0) {
      return 1;
    }
    auth.bytes = auth_bytes;
    auth.len = auth_len;
  }

  if (generate) {
    rc = cmd_generate(output_path, handle, auth_path != NULL ? &auth : NULL, tpm_device, label, issuer);
  } else {
    rc = totp_tpm_delete_parent(handle, auth_path != NULL ? &auth : NULL, tpm_device) == 0 ? 0 : 1;
  }

  if (auth_bytes != NULL) {
    sodium_free(auth_bytes);
  }
  return rc;
}
