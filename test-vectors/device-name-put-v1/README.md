# Device name PUT exchanges, v1

`name-put-replies.json` is copied byte-for-byte from `cortexkit-cloud` at
commit `84e8092f`, path `test-vectors/rendezvous/name-put-replies.json`.
It records `PUT /v1/device/name` requests and replies, including the raw
request bytes in `body_base64`. Callosum uses these exchanges to check its
request encoding, local name validation, and handling of cloud replies.
