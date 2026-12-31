# Kept settings of Local Sharing

`v1.1.0/sharing.enc` was written by the released version 1.1.0 (`1.0.0 build 2`). The test `settings.rs`
opens a copy of it, to check that an update keeps the shared folders, the passwords, the allowed devices and
the certificate that devices have accepted.

It protects nothing: the key is 32 times `0x11`, the ID of the vault is 16 times `0x22`, and the certificate
is for a made-up name. Do not write it again with a newer version. A later change of the format gets a
folder of its own.
