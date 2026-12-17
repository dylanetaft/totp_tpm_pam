/*
 * Second factor for an account that already reached this module.
 *
 *   auth required /path/to/pam_totp_tpm.so [device=/dev/tpmrmN]
 *
 * Reads ~/.totp_tpm_pam. There is no nullok. A missing blob fails. The
 * surrounding pam.d stack decides who is asked. This host's PAM does not
 * search /usr/local, so the module path must be absolute.
 */

#define PAM_SM_AUTH

#include "totp_tpm.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <security/pam_modutil.h>
#include <sodium.h>

#define BLOB_FILE_MAX 8192

static int parse_device(int argc, const char **argv, const char **device) {
  int i;

  *device = NULL;
  if (argc < 0 || (argc > 0 && argv == NULL)) {
    return -1;
  }
  for (i = 0; i < argc; i++) {
    const char *arg = argv[i];
    if (arg == NULL || strncmp(arg, "device=", 7) != 0) {
      return -1;
    }
    if (*device != NULL) {
      return -1;
    }
    *device = arg + 7;
    if (totp_tpm_device_ok(*device) != 0) {
      return -1;
    }
  }
  return 0;
}

static int home_ok(const char *home) {
  size_t i;
  size_t n;

  if (home == NULL || home[0] != '/') {
    return 0;
  }
  n = strlen(home);
  if (n <= 1 || n >= 4000) {
    return 0;
  }
  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)home[i];
    if (c < 0x20 || c == 0x7f) {
      return 0;
    }
  }
  return 1;
}

static int blob_path(const char *home, char *path, size_t path_len) {
  size_t n = strlen(home);
  int wrote;

  while (n > 1 && home[n - 1] == '/') {
    n--;
  }
  wrote = snprintf(path, path_len, "%.*s/%s", (int)n, home, TOTP_TPM_BLOB_NAME);
  if (wrote < 0 || (size_t)wrote >= path_len) {
    return -1;
  }
  return 0;
}

enum blob_read {
  READ_OK = 0,
  READ_MISSING,
  READ_SYMLINK,
  READ_DENIED,
  READ_BAD
};

static int read_user_blob(const char *path, uid_t uid, uint8_t **out, size_t *out_len) {
  int fd = -1;
  struct stat st;
  uint8_t text[BLOB_FILE_MAX + 1] = {0};
  uint8_t *bin = NULL;
  size_t n = 0;
  size_t bin_len = 0;
  const char *end = NULL;
  ssize_t got;
  int status = READ_BAD;

  *out = NULL;
  *out_len = 0;
  fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) {
    if (errno == ENOENT) {
      return READ_MISSING;
    }
    if (errno == ELOOP) {
      return READ_SYMLINK;
    }
    return READ_DENIED;
  }
  if (fstat(fd, &st) != 0) {
    close(fd);
    return READ_DENIED;
  }
  if (!S_ISREG(st.st_mode) || (st.st_mode & 0777) != 0600 || (st.st_uid != uid && st.st_uid != 0)) {
    close(fd);
    return READ_DENIED;
  }
  while (n < BLOB_FILE_MAX) {
    got = read(fd, text + n, BLOB_FILE_MAX - n);
    if (got < 0) {
      if (errno == EINTR) {
        continue;
      }
      goto bad;
    }
    if (got == 0) {
      break;
    }
    n += (size_t)got;
  }
  if (n == BLOB_FILE_MAX) {
    uint8_t extra;
    do {
      got = read(fd, &extra, 1);
    } while (got < 0 && errno == EINTR);
    if (got != 0) {
      goto bad;
    }
  }
  close(fd);
  fd = -1;

  if (n > 0 && text[n - 1] == '\n') {
    n--;
    if (n > 0 && text[n - 1] == '\r') {
      n--;
    }
  }
  text[n] = '\0';
  if (n == 0 || memchr(text, '\n', n) != NULL || memchr(text, '\r', n) != NULL) {
    goto bad;
  }

  bin = malloc(n);
  if (bin == NULL) {
    goto bad;
  }
  if (sodium_base642bin(bin, n, (const char *)text, n, NULL, &bin_len, &end, sodium_base64_VARIANT_ORIGINAL) !=
          0 ||
      end != (const char *)text + n) {
    goto bad;
  }
  sodium_memzero(text, sizeof(text));
  *out = bin;
  *out_len = bin_len;
  return READ_OK;

bad:
  if (fd >= 0) {
    close(fd);
  }
  sodium_memzero(text, sizeof(text));
  if (bin != NULL) {
    sodium_memzero(bin, n > 0 ? n : 1);
    free(bin);
  }
  return status;
}

static void wipe_response(char *response) {
  if (response == NULL) {
    return;
  }
  sodium_memzero(response, strlen(response) + 1);
  free(response);
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
  const char *device = NULL;
  const char *user = NULL;
  const struct passwd *pwd;
  char path[4096];
  uint8_t *raw = NULL;
  size_t raw_len = 0;
  totp_blob_child *child = NULL;
  char *response = NULL;
  int read_rc;
  int pr;
  int verified;
  int status = PAM_AUTH_ERR;

  (void)flags;
  if (parse_device(argc, argv, &device) != 0) {
    pam_syslog(pamh, LOG_ERR, "unknown or invalid argument");
    return PAM_SERVICE_ERR;
  }
  {
    const char *node = device != NULL ? device : TOTP_TPM_DEFAULT_DEVICE;
    struct stat st;
    if (stat(node, &st) != 0 || !S_ISCHR(st.st_mode)) {
      pam_syslog(pamh, LOG_ERR, "TPM device is not a character device");
      return PAM_SERVICE_ERR;
    }
  }
  if (sodium_init() < 0) {
    pam_syslog(pamh, LOG_ERR, "sodium_init failed");
    return PAM_SERVICE_ERR;
  }

  pr = pam_get_user(pamh, &user, NULL);
  if (pr != PAM_SUCCESS) {
    return pr;
  }
  if (user == NULL || user[0] == '\0' || strchr(user, '/') != NULL) {
    pam_syslog(pamh, LOG_ERR, "refusing user name");
    return PAM_USER_UNKNOWN;
  }
  /* Owned by the PAM handle. Do not free. */
  pwd = pam_modutil_getpwnam(pamh, user);
  if (pwd == NULL || !home_ok(pwd->pw_dir) || blob_path(pwd->pw_dir, path, sizeof(path)) != 0) {
    pam_syslog(pamh, LOG_ERR, "cannot resolve home for %s", user);
    status = PAM_USER_UNKNOWN;
    goto out;
  }
  read_rc = read_user_blob(path, pwd->pw_uid, &raw, &raw_len);
  if (read_rc != READ_OK) {
    if (read_rc == READ_MISSING) {
      pam_syslog(pamh, LOG_NOTICE, "no blob for %s", user);
    } else if (read_rc == READ_SYMLINK) {
      pam_syslog(pamh, LOG_ERR, "blob for %s is a symlink", user);
    } else if (read_rc == READ_DENIED) {
      pam_syslog(pamh, LOG_ERR, "blob for %s must be mode 0600 and owned by the user or root", user);
    } else {
      pam_syslog(pamh, LOG_ERR, "rejected blob for %s", user);
    }
    goto out;
  }
  if (totp_blob_decode(raw, raw_len, &child) != 0) {
    pam_syslog(pamh, LOG_ERR, "blob for %s is not a wrapped TOTP child", user);
    goto out;
  }
  sodium_memzero(raw, raw_len);
  free(raw);
  raw = NULL;

  pr = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &response, "Verification code: ");
  if (pr != PAM_SUCCESS) {
    pam_syslog(pamh, LOG_ERR, "prompt failed for %s", user);
    status = pr;
    goto out;
  }
  verified = totp_tpm_verify(child, response, device);
  if (verified == 0) {
    status = PAM_SUCCESS;
  } else if (verified == 1) {
    pam_syslog(pamh, LOG_NOTICE, "authentication failure for %s", user);
    status = PAM_AUTH_ERR;
  } else {
    pam_syslog(pamh, LOG_ERR, "verification error for %s", user);
    status = PAM_AUTH_ERR;
  }

out:
  wipe_response(response);
  if (raw != NULL) {
    sodium_memzero(raw, raw_len);
    free(raw);
  }
  totp_blob_child_free(child);
  return status;
}

/*
 * PAM calls this with the same arguments after a successful authenticate.
 * There are no credentials to set. Failing here would reject a good code.
 */
PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
  (void)pamh;
  (void)flags;
  (void)argc;
  (void)argv;
  return PAM_SUCCESS;
}
