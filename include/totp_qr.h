#ifndef TOTP_QR_H
#define TOTP_QR_H

#include <stdio.h>

/**
 * @file totp_qr.h
 * @brief Draw an otpauth URL as a terminal QR code.
 */

/**
 * @brief Draw @p url to @p fp as UTF-8 half-blocks on a white background.
 *
 * Does not write the URL anywhere else.
 * @return 0 on success, -1 if the QR code cannot be drawn.
 */
int totp_qr_display(FILE *fp, const char *url);

#endif
