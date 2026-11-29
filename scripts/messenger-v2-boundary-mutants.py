#!/usr/bin/env python3
"""Run assertion-only V2 boundary controls through Go overlays.

Sources are never edited. A compile error, timeout, setup error, missing pattern,
or surviving mutant fails the run. Logs stay in the caller's evidence directory.
"""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

CONTROLS = [
    (
        "retired-config",
        "pkg/servicebridge/node.go",
        "type NodeConfig struct {",
        'type NodeConfig struct {\nMessengerSocket string `json:"messenger_socket,omitempty"`',
        "./pkg/servicebridge",
        "TestV2NodeConfigRefusesRetiredCarriers",
        "retired carrier configuration was accepted",
    ),
    (
        "hint-only-first-contact",
        "pkg/servicebridge/rail_carrier.go",
        "return err == nil\n}\n\n// Send implements PacketTransport.",
        "return err == nil && c.config.Cards.Has(recipient)\n}\n\n// Send implements PacketTransport.",
        "./pkg/servicebridge",
        "TestRailRoutingUsesTheVerifiedHintWithoutAnImportedCard",
        "a valid directory hint was not a relay route",
    ),
    (
        "loopback-peer",
        "pkg/servicebridge/relay_trust.go",
        "if loopbackRelay(base) && !ownRelaysOnLoopback(config.RelayURLs) {",
        "if false && loopbackRelay(base) && !ownRelaysOnLoopback(config.RelayURLs) {",
        "./pkg/servicebridge",
        "TestV2RelayFactoryPreservesTheLoopbackBoundary",
        "public deployment accepted a peer loopback relay",
    ),
    (
        "nil-contact-issuer",
        "pkg/servicebridge/node.go",
        "func (n *Node) contacts() contactIssuer {\n\tif n.Relay == nil {\n\t\treturn nil\n\t}\n\treturn n.Relay",
        "func (n *Node) contacts() contactIssuer {\n\tif false && n.Relay == nil {\n\t\treturn nil\n\t}\n\treturn n.Relay",
        "./pkg/servicebridge",
        "TestANodeWithoutRelaysHasNoContactIssuer",
        "typed nil rail exposed as contact issuer",
    ),
    (
        "current-runtime-schema",
        "pkg/channels/tosmessenger/wire.go",
        "requestSchema  = localapi.RequestSchema",
        'requestSchema  = "tos.messaging.local-request.v10"',
        "./pkg/channels/tosmessenger",
        "TestClientUsesTheCurrentDaemonRequestSchema",
        "emitted retired request schema",
    ),
    (
        "builtin-profile-validation",
        "pkg/channels/tosmessenger/builtin_profile.go",
        "func checkBuiltinProfile(path, socket string) error {",
        "func checkBuiltinProfile(path, socket string) error {\nreturn nil",
        "./pkg/channels/tosmessenger",
        "TestBuiltinProfileBindsSocketCarrierAndPrivateBytes",
        "invalid profile accepted",
    ),
    (
        "builtin-start-wiring",
        "pkg/channels/tosmessenger/channel.go",
        "if err := checkBuiltinProfile(c.settings.DaemonConfigFile, c.settings.SocketPath); err != nil {",
        "if err := checkBuiltinProfile(c.settings.DaemonConfigFile, c.settings.SocketPath); false && err != nil {",
        "./pkg/channels/tosmessenger",
        "TestChannelRefusesExternalCarrierBeforePolling",
        "external carriage was started",
    ),
    (
        "expired-offer-release",
        "pkg/earning/guarantor_provider.go",
        'releaseBytes, fence, coordinator.PolicyRevision, coordinator.MandateDigest, "", nonAcceptanceDigest,\n\t\t\tfence.Body.ExpiresAtUnix)',
        'releaseBytes, fence, coordinator.PolicyRevision, coordinator.MandateDigest, "", nonAcceptanceDigest,\n\t\t\tminUint64(input.Offer.ExposureAdmissionReceipt.Body.ExpiresAtUnix, fence.Body.ExpiresAtUnix))',
        "./pkg/earning",
        "TestGuarantorProviderIssuesReservedOfferAndLinearizesAcceptance",
        "portfolio release action is not authorized",
    ),
    (
        "expired-offer-release-resume",
        "pkg/earning/guarantor_provider.go",
        "plan.Action.MandateDigest, plan.Action.ApprovalDigest, plan.Action.ExpectedPriorState,\n\t\t\tfence.Body.ExpiresAtUnix)",
        "plan.Action.MandateDigest, plan.Action.ApprovalDigest, plan.Action.ExpectedPriorState,\n\t\t\tminUint64(input.Offer.ExposureAdmissionReceipt.Body.ExpiresAtUnix, fence.Body.ExpiresAtUnix))",
        "./pkg/earning",
        "TestGuarantorProviderIssuesReservedOfferAndLinearizesAcceptance",
        "portfolio release action is not authorized",
    ),
]


def run(root, command, log):
    env = dict(os.environ, GOWORK="off")
    result = subprocess.run(
        command,
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=600 if "./pkg/earning" in command else 180,
        check=False,
    )
    log.write_text(result.stdout + result.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    args.logs.mkdir(parents=True, exist_ok=True)
    baselines = set()
    for label, relative, before, after, package, test, assertion in CONTROLS:
        command = [
            "go",
            "test",
            "-count=1",
            "-tags",
            "goolm,stdjson",
            package,
            "-run",
            f"^{test}$",
        ]
        if (package, test) not in baselines:
            baseline = run(root, command, args.logs / f"{label}-baseline.log")
            if baseline.returncode != 0:
                raise SystemExit(f"INVALID {label}: unmutated baseline failed")
            baselines.add((package, test))
        path = root / relative
        source = path.read_text()
        if source.count(before) != 1:
            raise SystemExit(f"INVALID {label}: pattern count {source.count(before)}")
        with tempfile.TemporaryDirectory(prefix="messenger-v2-control-") as temp:
            temp = Path(temp)
            mutated = temp / path.name
            mutated.write_text(source.replace(before, after, 1))
            overlay = temp / "overlay.json"
            overlay.write_text(json.dumps({"Replace": {str(path): str(mutated)}}))
            command[2:2] = ["-overlay", str(overlay)]
            result = run(root, command, args.logs / f"{label}-red.log")
            output = result.stdout + result.stderr
            if (
                result.returncode != 1
                or f"--- FAIL: {test}" not in output
                or assertion not in output
                or "[build failed]" in output
                or "panic:" in output
            ):
                raise SystemExit(f"INVALID or SURVIVED {label}: see its log")
        print(f"RED {label}: {assertion}", flush=True)
    print(f"{len(CONTROLS)}/{len(CONTROLS)} assertion controls red")


if __name__ == "__main__":
    main()
