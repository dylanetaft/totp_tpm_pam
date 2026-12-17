# TOTP-TPM PAM Tools

## Purpose

Provides TPM-backed TOTP authentication for SSH, so autonomous coding agents cannot easily read or exfiltrate the shared secret used to mint codes.

### Threat model

The standard `google-authenticator` PAM module stores the shared secret (and recovery codes) in a user’s home directory. An AI agent can accidentally pull this into its context. Even the “root-only” secret store is reachable if the agent has `sudo`.

This tool stores the parent key in the TPM:

- **Non-root agent**: cannot read the secret or mint codes for its own user.
- **Root agent**: can mint short-lived codes, but the long-term secret never appears in the session’s context.
- **Malicious third party on cloud-hosted agent PC**: Surface area becomes limited to only when cloud agent is logged in, no pulling secret out of context and storing  

### Build Requirements ###
PAM library, libsodium, libqrencode, tpm2-tss 

### Usage

```bash
cmake -S . -B build
cmake --build build
sudo make install
```

Install a key for a user:

```bash
sudo totppam -g /home/user/.totp_tpm_pam
```

Scan the QR code with your authenticator app, then clear the screen. Do not expose the QR code or secret to the agent’s environment.

### Example SSH + PAM configuration

Require pubkey + TOTP only for members of the `twofactor` group.

`/etc/pam.d/sshd`:

```
auth [success=1 default=ignore] pam_access.so accessfile=/etc/security/access-2fa.conf
auth    required        /usr/local/lib64/security/pam_totp_tpm.so
auth [success=1 default=ignore] pam_succeed_if.so user ingroup twofactor
auth substack system-remote-login
account    include      system-remote-login
password   include      system-remote-login
session    include      system-remote-login
```

`/etc/security/access-2fa.conf`:

```
+:ALL EXCEPT (twofactor):ALL
-:ALL:ALL
```

`sshd_config` (or a drop-in):

```
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no

Match Group twofactor
    PasswordAuthentication no
    KbdInteractiveAuthentication yes
    AuthenticationMethods publickey,keyboard-interactive:pam
```

Then:

```bash
sudo systemctl reload sshd
```

Keep a root session open while testing so you do not lock yourself out.

### License ###

Software is covered under GPL 3.0, see LICENSE file for details
This repository is not affiliated with Google
base32 implementation covered under MIT license documented in source code
