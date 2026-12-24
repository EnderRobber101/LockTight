# Kept vaults

`dc6ac3c/` is a throwaway vault that LockTight at commit `dc6ac3c` made, with changes staged in the
Finder folder and not uploaded. That version kept no lasting identity for staged changes and no
record of the recovery kit. The tests in `third_review.rs` (core and mount) open a copy of it, to
check that an update never sends an old edit to the wrong file.

- `drive/`: the storage folder that stands in for Google Drive.
- `home/`: LockTight's own folder on the Mac, with the staged changes in `vaults/*/stage`.
- `words.txt`, `vault_id.txt`: its recovery words and ID. They protect nothing: the vault holds only
  generated test files, and its passphrase is in the tests.

Do not make it again with a newer version. A later format change gets a folder of its own.
