Labelled detection corpus. `labels.json` lists every expected usage
(one-based line of the usage's first character) and the response fields the
code reads from it. Files without labels are decoys: look-alike calls,
comments, strings, dead code, vendored, generated and test code, a Redux
reducer whose action types look like webhook events, and protobuf output that
names a Stripe field.
