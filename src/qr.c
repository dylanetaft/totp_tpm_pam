#include "totp_qr.h"

#include <qrencode.h>

#define ANSI_RESET "\x1b[0m"
#define ANSI_BLACK_ON_WHITE "\x1b[30;47m"
#define UTF8_FULL "\xe2\x96\x88"
#define UTF8_UPPER "\xe2\x96\x80"
#define UTF8_LOWER "\xe2\x96\x84"

static int module_dark(const QRcode *qr, int x, int y) {
  if (x < 0 || y < 0 || x >= qr->width || y >= qr->width) {
    return 0;
  }
  return qr->data[(y * qr->width) + x] & 1;
}

static void repeat_spaces(FILE *fp, int n) {
  int i;
  for (i = 0; i < n; i++) {
    fputc(' ', fp);
  }
}

static void display_utf8(FILE *fp, const QRcode *qr) {
  const int quiet = 4;
  int y;
  int x;

  fputs(ANSI_BLACK_ON_WHITE, fp);
  for (y = 0; y < quiet / 2; y++) {
    repeat_spaces(fp, qr->width + (quiet * 2));
    fputc('\n', fp);
  }
  for (y = 0; y < qr->width; y += 2) {
    repeat_spaces(fp, quiet);
    for (x = 0; x < qr->width; x++) {
      const int top = module_dark(qr, x, y);
      const int bottom = module_dark(qr, x, y + 1);
      if (top && bottom) {
        fputs(UTF8_FULL, fp);
      } else if (top) {
        fputs(UTF8_UPPER, fp);
      } else if (bottom) {
        fputs(UTF8_LOWER, fp);
      } else {
        fputc(' ', fp);
      }
    }
    repeat_spaces(fp, quiet);
    fputc('\n', fp);
  }
  for (y = 0; y < quiet / 2; y++) {
    repeat_spaces(fp, qr->width + (quiet * 2));
    fputc('\n', fp);
  }
  fputs(ANSI_RESET, fp);
}

int totp_qr_display(FILE *fp, const char *url) {
  QRcode *qr;

  if (fp == NULL || url == NULL || url[0] == '\0') {
    return -1;
  }
  qr = QRcode_encodeString8bit(url, 0, QR_ECLEVEL_M);
  if (qr == NULL) {
    return -1;
  }
  display_utf8(fp, qr);
  fflush(fp);
  QRcode_free(qr);
  return 0;
}
