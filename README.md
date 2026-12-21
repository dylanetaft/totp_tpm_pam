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

Require pubkey + TOTP only for members of the `twofactor` group. The
`pam_succeed_if` selectors use Linux-PAM's group membership checks. The first
selector maps `auth_err` (the expected "not a member" result) to a one-line
skip; other unlisted errors use `die`. See the NSS caveat below.

`/etc/pam.d/sshd`:

```
auth [success=ok auth_err=1 ignore=ignore default=die] pam_succeed_if.so quiet user ingroup twofactor
auth required /usr/local/lib64/security/pam_totp_tpm.so
auth [success=1 auth_err=ignore ignore=ignore default=die] pam_succeed_if.so quiet user ingroup twofactor
auth substack system-remote-login
account    include      system-remote-login
password   include      system-remote-login
session    include      system-remote-login
```

In this stack, `PAM_AUTH_ERR` (`auth_err`) is the expected "not a member"
result. On the first selector, `auth_err=1` skips the next line (TOTP). On the
second selector, `auth_err=ignore` lets non-members continue to the normal
authentication stack. Other return codes use `default=die`.

Both selectors need `ignore=ignore`: `pam_succeed_if` returns `PAM_IGNORE`
from `pam_sm_setcred`, and sshd runs authenticate/setcred in separate
processes, losing libpam's cached result. Unlisted, `PAM_IGNORE` hits the
explicit `default=die` — `PAM: pam_setcred(): Permission denied` after a
good code (see [linux-pam#583](https://github.com/linux-pam/linux-pam/issues/583)).
Both lines need it; setcred dispatch starts at the first selector.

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

### Limitations ### 

The verifier accepts codes from the current and adjacent 30-second time steps.
Replay state is not persisted, so a valid code may be accepted more than once
During that acceptance window. 

Linux-PAM's `pam_succeed_if` can report some group lookup failures as
`PAM_AUTH_ERR`. If your NSS or group database can fail, require TOTP for all
users or use a selector that distinguishes lookup errors from non-membership.
If you are using LDAP for example, rely on a LDAP PAM module that supports
something like the ignore_authinfo_unavail option to provide the right behavior.

### License ###

Software is covered under GPL 3.0, see LICENSE file for details
This repository is not affiliated with Google
base32 implementation covered under MIT license documented in source code
