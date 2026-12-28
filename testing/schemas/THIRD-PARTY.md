# Third-party files

The rest of this directory was written for splicefuzz and has its license. This file was not. It is copied without changes.

| File | From | Version | SHA-256 | Terms |
| --- | --- | --- | --- | --- |
| `sarif-2.1.0/sarif-schema-2.1.0.json` | [docs.oasis-open.org](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json) | SARIF 2.1.0 plus Errata 01, OASIS Standard, 28 August 2023 | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` | Copyright © OASIS Open 2023. The notices are in [`NOTICES.txt`](sarif-2.1.0/NOTICES.txt) |

The schema itself has no notice. The [specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html) lists it as a part of the same work product, and its notices allow copies without restriction if the copyright notice and that section go with them, and if the document is not modified. `NOTICES.txt` is that section, with other line breaks.

It is only used by a test, which checks the sum before it reads the file. No published crate and no released binary has it.
