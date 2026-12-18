# Try Pactum locally

Intersect two policies, report every conflict by field and bind both approvals to one revision.

- Source: https://github.com/WillBeebe/pactum
- Website: https://pactum.fyi/
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)
- [Cogitamus research](https://cogitamus.fyi/) explores how two teachers can help a frozen listener solve new problems. [Cogito](https://cogitamus.fyi/#cogito) is the individual model that chooses what to ask.

## Get Pactum

Use Git and Go 1.26 or newer. Pactum uses only the standard library and runs offline. Build the command once so that its exit codes reach your shell.

```sh
git clone https://github.com/WillBeebe/pactum.git
cd pactum
go build -o bin/pactum ./cmd/pactum
```

## Negotiate

Intersect the two example policies. The negotiation is feasible, so the command exits 0.

```sh
bin/pactum negotiate \
  --policy-a examples/policy_acme.json \
  --policy-b examples/policy_nova.json
```

## See a conflict

Now try a policy that cannot agree. Expect exit code 3 and structured conflicts on standard output.

```sh
bin/pactum negotiate \
  --policy-a examples/policy_acme.json \
  --policy-b examples/policy_conflict.json
```

## Limits

Pactum computes policy intersections and verifies approvals. It never executes tools, invokes models or calls external APIs. Pin public keys out of band before relying on an agreement.
