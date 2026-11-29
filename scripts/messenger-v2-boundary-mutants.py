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
        "return ctx.Err() == nil",
        "return ctx.Err() == nil && c.config.Cards.Has(recipient)",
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
        "paid-route-local-factory",
        "pkg/servicebridge/rail_carrier.go",
        "err == nil && client != nil {",
        "(err == nil && client != nil) || err != nil {",
        "./pkg/servicebridge",
        "TestPaidRouteRequiresAUsableRelayClient",
        "paid route passed with every relay refused by the local factory",
    ),
    (
        "paid-route-description",
        "pkg/servicebridge/rail_carrier.go",
        "return c.lane.CheckRelayDescriptions(ctx, relays)",
        "if len(relays) > 0 { return nil }; return c.lane.CheckRelayDescriptions(ctx, relays)",
        "./pkg/servicebridge",
        "TestPaidRouteRejectsRelaysThatRefuseDescribe",
        "payment route accepted relays that refused Describe",
    ),
    (
        "relay-client-cache-eviction",
        "pkg/servicebridge/relay_trust.go",
        "delete(clients, order[next])",
        'if len(clients) >= len(order) { return nil, errors.New("cache is full") }',
        "./pkg/servicebridge",
        "TestRelayClientCacheEvictsOldURLs",
        "valid relay 64 refused",
    ),
    (
        "failed-carrier-open-cleanup",
        "pkg/servicebridge/rail_carrier.go",
        "}(carrier)\n\trouting :=",
        "}(nil)\n\trouting :=",
        "./pkg/servicebridge",
        "TestInvalidRailDirectoriesReleaseWriterLocks",
        "valid retry after failed open",
    ),
    (
        "future-transport-delegation",
        "pkg/servicebridge/preflight_relay.go",
        "if now < delegation.NotBefore {",
        "if false && now < delegation.NotBefore {",
        "./pkg/servicebridge",
        "TestPreflightRejectsTransportBeforeNotBefore",
        "future transport delegation reported as ready",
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
        "expired-offer-release-resume",
        "pkg/earning/guarantor_provider.go",
        "plan.Action.MandateDigest, plan.Action.ApprovalDigest, plan.Action.ExpectedPriorState,\n\t\t\tfence.Body.ExpiresAtUnix)",
        "plan.Action.MandateDigest, plan.Action.ApprovalDigest, plan.Action.ExpectedPriorState,\n\t\t\tminUint64(input.Offer.ExposureAdmissionReceipt.Body.ExpiresAtUnix, fence.Body.ExpiresAtUnix))",
        "./pkg/earning",
        "TestGuarantorProviderIssuesReservedOfferAndLinearizesAcceptance",
        "portfolio release action is not authorized",
    ),
    (
        "late-ordinary-decision",
        "pkg/earning/guarantor_provider_e2e_test.go",
        "decidedAt = time.Unix(int64(terms.TerminalResolutionDeadlineUnix)-10, 0).UTC()",
        "decidedAt = now.Add(4 * time.Minute)",
        "./pkg/earning",
        "TestGuarantorRefusesOrdinaryDecisionThatCannotCloseBeforeTerminalDeadline",
        "late ordinary decision was not refused for its continuation budget",
    ),
    (
        "filing-close-revision",
        "pkg/earning/guarantor_close.go",
        "filingReceipt.Body.ClosedCoverageRevision",
        "frozen.Record.CoverageRevision",
        "./pkg/earning",
        "TestGuarantorLateRecoveryPathAllowsOneChallengeAndPaysByItsDeadline",
        "terminal claim set coverage revisions do not follow its filing close",
    ),
    (
        "filing-close-time",
        "pkg/earning/guarantor_close.go",
        "filingReceipt.Body.ClosedAtUnix",
        "uint64(now.Unix())",
        "./pkg/earning",
        "TestGuarantorLateRecoveryPathAllowsOneChallengeAndPaysByItsDeadline",
        "terminal claim set times do not follow its filing close",
    ),
    (
        "collateral-release-time",
        "pkg/earning/guarantor_close.go",
        "if position.Terms.CollateralTerms != nil &&",
        "if false && position.Terms.CollateralTerms != nil &&",
        "./pkg/earning",
        "TestGuarantorCollateralAttestedCoverageVerifiesFromTheJournal",
        "collateral guard did not retain the reserved portfolio",
    ),
    (
        "collateral-fresh-release-guard",
        "pkg/earning/guarantor_close.go",
        "if err = requireGuarantorReleaseDue(terminalBody, now); err != nil {",
        "if err = requireGuarantorReleaseDue(terminalBody, now); false && err != nil {",
        "./pkg/earning",
        "TestGuarantorCollateralAttestedCoverageVerifiesFromTheJournal",
        "collateral guard did not retain the reserved portfolio",
    ),
    (
        "collateral-resumed-release-guard",
        "pkg/earning/guarantor_close_recovery.go",
        "if err := requireGuarantorReleaseDue(terminalSet.Body, now); err != nil {",
        "if err := requireGuarantorReleaseDue(terminalSet.Body, now); false && err != nil {",
        "./pkg/earning",
        "TestGuarantorCollateralAttestedCoverageVerifiesFromTheJournal",
        "resumed collateral guard did not retain the reserved portfolio",
    ),
    (
        "activation-window",
        "pkg/earning/guarantor_provider.go",
        "input.ActivatedAtUnix < input.AcceptanceReceipt.Body.AcceptedAtUnix ||",
        "input.ActivatedAtUnix < terms.CoverageStartsAtUnix ||",
        "./pkg/earning",
        "TestGuarantorCoordinatorResumesAfterBeingKilled",
        "Guarantor activation schedule is invalid",
    ),
    (
        "activation-logged-time",
        "pkg/earning/guarantor_provider.go",
        "input.ActivatedAtUnix = activationAdmission.ReceivedAtUnix",
        "input.ActivatedAtUnix = uint64(activatedAt.Unix())",
        "./pkg/earning",
        "TestGuarantorCoordinatorResumesAfterBeingKilled",
        "activation time differs",
    ),
    (
        "claim-ingress-stage-time",
        "pkg/earning/guarantor_provider.go",
        "ingressAction, ingressResolution, fence, ingressReceivedAt)",
        "ingressAction, ingressResolution, fence, now)",
        "./pkg/earning",
        "TestGuarantorCoordinatorResumesAfterBeingKilled",
        "claim ingress time differs",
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
    labels = [row[0] for row in CONTROLS]
    if len(labels) != len(set(labels)):
        raise SystemExit("INVALID: duplicate control labels")
    for label, relative, before, *_ in CONTROLS:
        if (root / relative).read_text().count(before) != 1:
            raise SystemExit(f"INVALID {label}: pattern is not unique")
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
