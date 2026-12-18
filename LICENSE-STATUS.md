# License: MIT

This project is licensed under the MIT License; see `LICENSE`
for the full text. Copyright (c) 2026 MRB contributors.

`package.json` therefore declares `"license": "MIT"`. It also
keeps `"private": true`, which only prevents accidental
publication to the npm registry; it is not a license restriction
and does not limit use, copying, modification, or redistribution
under the MIT terms. Removing `private: true` is a pre-release
decision for the project owner and has not been taken yet.

Scope notes:

- The MIT grant covers this tree's own code and docs. There is
  no third-party code in this tree and the root package has
  zero npm dependencies; the manual credential path needs no
  connector.
- The historical frozen test fixture (`frozen-28`) from an
  earlier candidate is **not** carried into this tree, so no
  fixture identity object and no historical optional-dependency
  declaration ships here.
- The grant does not cover Tencent/QQ or Meta/Muse trademarks,
  platform services, or any optional external connector a user
  might install separately (e.g. for QR scan-connect); such a
  component's license status is for the user to verify.
