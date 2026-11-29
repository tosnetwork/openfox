# Rail test artifacts

`native-registry-code.boc.base64` is the Registry v2 artifact copied without
regeneration from the ai provider fixture at commit
`8ac8be165f79974a55fa7db495735add6ea46b4a`.
Its code-cell hash is
`688537813d5e089a3caae0f9607141c917b222da5437f91187a9b38c38f2212a`;
the base64 file SHA-256 is
`a7869ca6f3116a4a43d87c91e7dd1de701259d3d9e0f150de3f517eaf8ed5809`.
The pinned real custody helper verifies this artifact in the setup suite.
The former Registry v1 artifact is deliberately retired; tests never rewrite
this fixture on a mismatch.

`service-actor-rail-work-frames-v1.json` pins the application frame encoding.
The application frame version is independent of the V2 relay transport.
