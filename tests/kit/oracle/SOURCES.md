# Historical test sources

The source archives contain the exact files used by the recorded VRF and ACL
oracles. `sources.json` records their original commit IDs and SHA-256 hashes.
The tests check every recorded fixture against these bytes. They do not require
old Git objects or use the current source as a substitute for historical evidence.

The archives were copied from the original commits before history curation.
Their file content and the recorded oracle outcomes are unchanged. Archive members
are regular files with deterministic metadata. Tests read them without extracting
them to the filesystem.

`../history.json` maps the reference comparison's original baseline to its new
commit ID. The comparison tool checks that the Git tree is unchanged before
creating a historical checkout. Use a full clone for the `--explain` command.
