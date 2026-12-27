# Third-party files

The rest of this directory was written for splicefuzz and has its license. These files were not. They are copied without changes, with the header they had.

| File | From | License |
| --- | --- | --- |
| `c-ares/target.cc` | [google/fuzzer-test-suite](https://github.com/google/fuzzer-test-suite/tree/6955fc97efedfda7dcc0979658b169d7eeb5ccd6/c-ares-CVE-2016-5180), `c-ares-CVE-2016-5180/target.cc` | Apache-2.0 |
| `libxml2/target.cc` | the same repository and commit, `libxml2-v2.9.2/target.cc` | Apache-2.0 |
| `openssl/target.cc` | the same repository and commit, `openssl-1.0.1f/target.cc` | Apache-2.0 |

The text of the license is in [`LICENSE`](../../LICENSE).

Everything else that is not ours is downloaded and not committed: the libraries, the harness and the dictionary of libplist (LGPL-2.1-or-later), the XML dictionary of AFL (Apache-2.0), and the certificate and the test key that the harness of OpenSSL reads. Each `cve.toml` has the address and the checksum of what it needs.
