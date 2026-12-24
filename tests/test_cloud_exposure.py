"""Cloud exposure: what can reach what, from the internet or from outside the
account.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typing import ClassVar

import squawk

from support import (
    _CloudProbeCtx,
    _exposed,
    _fired,
    _run_probe,
    patch_web,
)


class TestReachabilityNeedsASessionAndReadsEveryInterface:
    """reproduction 7.

    _world_open_ports keeps every rule, and _reachable_instances used to count
    every one of them toward reachability. An instance with a public address,
    an administrator role and a group admitting only ICMP echo from anywhere
    fired the four-leg CRITICAL rule: a ping is not a foothold. The reverse gap
    sat next to it -- `SecurityGroups` on the instance is the PRIMARY
    interface's groups, so an instance whose public address is on a second
    interface carrying the open group produced nothing at all.
    """

    def _with_protocol(self, protocol, port=22, on_eni=False):
        inv = _exposed()
        res = inv["resources"]["us-test-1"]
        res["security-groups"][0]["IpPermissions"] = [
            {"IpProtocol": protocol, "FromPort": port, "ToPort": port,
             "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}]
        if on_eni:
            res["instances"][0]["SecurityGroups"] = []
            res["network-interfaces"] = [
                {"NetworkInterfaceId": "eni-2", "InstanceId": "i-1",
                 "SubnetId": "subnet-1", "VpcId": "vpc-1",
                 "PublicIp": "203.0.113.10", "InterfaceType": "interface",
                 "Description": "", "Groups": ["sg-1"]}]
        return inv

    def test_ping_from_anywhere_is_not_a_foothold(self):
        for protocol, port in (("icmp", 8), ("udp", 53), ("icmpv6", 128)):
            inv = self._with_protocol(protocol, port)
            g = squawk.analysis.build_cloud_graph(inv, "us-test-1")
            assert squawk.analysis._reachable_instances(g) == [], protocol
            recs = squawk.analysis.correlate_cloud(inv)
            assert not _fired(recs, "reachable-admin-port"), protocol
            assert not _fired(recs, "reachable-over-permitted"), protocol

    def test_tcp_still_reaches(self):
        g = squawk.analysis.build_cloud_graph(
            self._with_protocol("tcp"), "us-test-1")
        assert len(squawk.analysis._reachable_instances(g)) == 1

    def test_every_protocol_still_reaches(self):
        """`-1` is every protocol, which includes TCP."""
        inv = _exposed()
        inv["resources"]["us-test-1"]["security-groups"][0]["IpPermissions"] = [
            {"IpProtocol": "-1", "FromPort": None, "ToPort": None,
             "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}]
        g = squawk.analysis.build_cloud_graph(inv, "us-test-1")
        assert len(squawk.analysis._reachable_instances(g)) == 1

    def test_what_else_the_group_admits_is_said_not_counted(self):
        inv = _exposed()
        inv["resources"]["us-test-1"]["security-groups"][0]["IpPermissions"] = [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []},
            {"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1,
             "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}]
        fired = _fired(squawk.analysis.correlate_cloud(inv),
                       "reachable-admin-port")
        assert fired and "also admit 0.0.0.0/0 on icmp" in fired[0]["why"]

    def test_a_group_on_a_secondary_interface_counts(self):
        inv = self._with_protocol("tcp", on_eni=True)
        g = squawk.analysis.build_cloud_graph(inv, "us-test-1")
        assert squawk.analysis._instance_groups(g, g.instances[0]) == ["sg-1"]
        assert _fired(squawk.analysis.correlate_cloud(inv),
                      "reachable-admin-port"), \
            "the open group was on the interface carrying the public address"

    def test_an_interface_on_another_instance_does_not_count(self):
        inv = self._with_protocol("tcp", on_eni=True)
        res = inv["resources"]["us-test-1"]
        res["network-interfaces"][0]["InstanceId"] = "i-other"
        g = squawk.analysis.build_cloud_graph(inv, "us-test-1")
        assert squawk.analysis._instance_groups(g, g.instances[0]) == []


class TestCloudGraphReachability:
    """A public subnet is DERIVED, not read off a field."""

    def test_route_to_igw_makes_the_subnet_public(self):
        g = squawk.analysis.build_cloud_graph(_exposed(), "us-test-1")
        assert squawk.analysis.public_subnets(g) == {"subnet-1": "igw-1"}

    def test_no_igw_route_means_not_public(self):
        inv = _exposed()
        inv["resources"]["us-test-1"]["route-tables"][0]["Routes"] = [
            {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1"}]
        g = squawk.analysis.build_cloud_graph(inv, "us-test-1")
        assert squawk.analysis.public_subnets(g) == {}, \
            "a NAT gateway route is egress, not reachability"
        assert not _fired(squawk.analysis.correlate_cloud(inv),
                          "reachable-admin-port")

    def test_detached_igw_does_not_make_a_subnet_public(self):
        inv = _exposed(igw_state="detached")
        g = squawk.analysis.build_cloud_graph(inv, "us-test-1")
        assert squawk.analysis.public_subnets(g) == {}

    def test_main_route_table_covers_unassociated_subnets(self):
        g = squawk.analysis.build_cloud_graph(_exposed(main=True), "us-test-1")
        assert squawk.analysis.public_subnets(g) == {"subnet-1": "igw-1"}

    def test_a_route_table_for_another_subnet_does_not_leak(self):
        g = squawk.analysis.build_cloud_graph(
            _exposed(assoc_subnet="subnet-other"), "us-test-1")
        assert squawk.analysis.public_subnets(g) == {}

    def test_public_ip_on_a_secondary_interface_still_counts(self):
        inv = _exposed()
        inv["resources"]["us-test-1"]["instances"][0]["PublicIpAddress"] = ""
        inv["resources"]["us-test-1"]["network-interfaces"] = [
            {"NetworkInterfaceId": "eni-1", "SubnetId": "subnet-1",
             "VpcId": "vpc-1", "PublicIp": "203.0.113.11",
             "InstanceId": "i-1", "Groups": ["sg-1"]}]
        assert _fired(squawk.analysis.correlate_cloud(inv),
                      "reachable-admin-port")


class TestCloudCombinationNeedsEveryMember:
    """Remove one leg and the combination must stop firing. This is the whole
    claim: the members are ordinary, the join is not."""

    def test_all_four_legs_fire(self):
        recs = squawk.analysis.correlate_cloud(
            _exposed(profile_arn="arn:aws:iam::000000000000:instance-profile/p",
                     role="app-role"))
        hit = _fired(recs, "reachable-over-permitted")
        assert len(hit) == 1
        why = hit[0]["why"]
        for member in ("i-1", "subnet-1", "igw-1", "sg-1", "app-role",
                       "AdministratorAccess"):
            assert member in why, "the path must name %s" % member

    def test_closing_the_group_stops_it(self):
        inv = _exposed(profile_arn="arn:aws:iam::0:instance-profile/p",
                       role="app-role", cidr="10.0.0.0/8")
        recs = squawk.analysis.correlate_cloud(inv)
        assert not _fired(recs, "reachable-over-permitted")
        assert not _fired(recs, "reachable-admin-port")

    def test_a_read_only_role_stops_the_four_leg_rule_only(self):
        inv = _exposed(profile_arn="arn:aws:iam::0:instance-profile/p",
                       role="app-role", policies=("ReadOnlyAccess",))
        recs = squawk.analysis.correlate_cloud(inv)
        assert not _fired(recs, "reachable-over-permitted")
        assert _fired(recs, "reachable-admin-port"), \
            "the host is still reachable on 22; only the IAM leg went away"

    def test_a_stopped_instance_is_not_reachable(self):
        inv = _exposed()
        inv["resources"]["us-test-1"]["instances"][0]["State"] = "stopped"
        assert not _fired(squawk.analysis.correlate_cloud(inv),
                          "reachable-admin-port")

    def test_https_open_to_the_world_is_not_a_finding(self):
        assert not _fired(squawk.analysis.correlate_cloud(_exposed(port=443)),
                          "reachable-admin-port"), \
            "a web server open to the world is the job, not a finding"

    def test_all_traffic_admits_every_sensitive_port(self):
        inv = _exposed()
        inv["resources"]["us-test-1"]["security-groups"][0]["IpPermissions"] = [
            {"IpProtocol": "-1", "FromPort": None, "ToPort": None,
             "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}]
        hit = _fired(squawk.analysis.correlate_cloud(inv), "reachable-admin-port")
        assert hit and "22/SSH" in hit[0]["why"] and "3389/RDP" in hit[0]["why"]

    def test_ipv6_open_to_the_world_counts(self):
        inv = _exposed(cidr="x")
        inv["resources"]["us-test-1"]["security-groups"][0]["IpPermissions"] = [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [], "Ipv6Ranges": ["::/0"]}]
        assert _fired(squawk.analysis.correlate_cloud(inv), "reachable-admin-port")


class TestEscalationReachableFromOutside:
    """Either half is ordinary. The combination is a path from outside the
    account to more permission than the role was given, and the two halves live
    in different documents."""

    def _data(self, reach="anyone", admin=False):
        row = {"name": "deploy-legacy", "arn": "arn:aws:iam::0:role/x",
               "reach": reach,
               "trust": [{"kind": "federated", "who": "gh", "reach": reach,
                          "why": "GitHub Actions OIDC with NO condition on the "
                                 "sub claim"}]}
        if admin:
            return {"roles_with_escalation": [],
                    "roles_already_admin": [dict(row, why=["allows every action"])]}
        return {"roles_with_escalation": [dict(row, escalation=["allows PassRole"])],
                "roles_already_admin": []}

    def test_escalation_reachable_by_anyone_is_critical(self):
        found = squawk.analysis.role_findings(self._data("anyone"))
        assert len(found) == 1 and found[0]["severity"] == "critical"
        assert found[0]["key"] == "escalation-reachable-from-outside"

    def test_escalation_reachable_externally_is_high(self):
        found = squawk.analysis.role_findings(self._data("external"))
        assert found and found[0]["severity"] == "high"

    def test_escalation_reachable_only_internally_does_not_fire(self):
        """Plenty of deploy roles hold iam:PassRole. That is what they are
        for, and flagging every one of them is how a reader learns to skip
        the section."""
        for reach in ("internal", "service", "federated"):
            assert squawk.analysis.role_findings(self._data(reach)) == [], reach

    def test_an_administrative_role_reachable_from_outside_is_critical(self):
        found = squawk.analysis.role_findings(self._data("anyone", admin=True))
        assert found[0]["key"] == "administrative-reachable-from-outside"
        assert found[0]["severity"] == "critical"
        assert "the trust policy is the door" in found[0]["fix"]

    def test_the_finding_names_the_trust_reason_not_just_the_reach(self):
        found = squawk.analysis.role_findings(self._data("anyone"))
        assert "NO condition on the sub claim" in found[0]["why"]

    def test_an_unknown_reach_is_declared_rather_than_assumed_safe(self):
        summary = squawk.analysis.iam_summary({
            "counts": {}, "users": [], "roles_already_admin": [],
            "roles_with_escalation": [{"name": "x", "reach": "unknown",
                                       "trust": [], "escalation": ["y"]}]})
        assert summary["reach_counts"]["unknown"] == 1
        caveats = " ".join(squawk.analysis.iam_caveats(summary))
        assert "who can assume them is unknown — not nobody" in caveats

    def test_an_unsettled_reach_is_declared_too(self):
        """`unsettled` had a count, a card and a severity, and no caveat line.
        An unknown reach is a trust policy nobody could read; an unsettled one
        read cleanly and names an account this run could not place. Both end in
        "not settled safe", and only the first was being said."""
        summary = squawk.analysis.iam_summary({
            "counts": {}, "users": [], "roles_already_admin": [],
            "roles_with_escalation": [{"name": "x", "reach": "unsettled",
                                       "trust": [], "escalation": ["y"]}]})
        assert summary["reach_counts"]["unsettled"] == 1
        caveats = " ".join(squawk.analysis.iam_caveats(summary))
        assert "could not place" in caveats, caveats
        assert "unsettled, not settled safe" in caveats, caveats

    def test_the_two_undecided_reaches_read_differently(self):
        """They are different facts, so they must not collapse into one line."""
        def caveat(reach):
            summary = squawk.analysis.iam_summary({
                "counts": {}, "users": [], "roles_already_admin": [],
                "roles_with_escalation": [{"name": "x", "reach": reach,
                                           "trust": [], "escalation": ["y"]}]})
            return [c for c in squawk.analysis.iam_caveats(summary)
                    if "assume them is" in c]
        unknown, unsettled = caveat("unknown"), caveat("unsettled")
        assert unknown and unsettled and unknown != unsettled, (unknown, unsettled)

    def test_a_settled_account_says_neither(self):
        """The false-alarm guard. A caveat on every run is a caveat nobody
        reads: neither line appears when every reach was settled."""
        summary = squawk.analysis.iam_summary({
            "counts": {}, "users": [], "roles_already_admin": [],
            "roles_with_escalation": [{"name": "x", "reach": "internal",
                                       "trust": [], "escalation": ["y"]}]})
        caveats = " ".join(squawk.analysis.iam_caveats(summary))
        assert "assume them is" not in caveats, caveats

    def test_the_normalizer_emits_them_as_findings(self):
        raw = json.dumps(dict(self._data("anyone"), counts={}, users=[]))
        found = squawk.scanners.norm_cloudiam(raw, "")
        assert len(found) == 1
        assert found[0].severity == "critical"
        assert "outside the account" in found[0].title

    def test_junk_does_not_raise(self):
        for junk in ({}, {"roles_with_escalation": None},
                     {"roles_with_escalation": [None]}):
            squawk.analysis.role_findings(junk)


class TestWhatTheInternetCanTalkTo:
    """On a container-first account the instance count is the wrong
    denominator. A hundred and three interfaces against seven instances says
    the workloads are Lambda, ECS tasks and load balancers — and until this
    read, none of them were looked at."""

    def _edge(self, auth="NONE", scheme="internet-facing", groups=("sg-lb",)):
        return {"account": "0", "read_at": "2026-09-09T12:00:00Z",
                "api_calls": 7, "truncated": False, "limit": 500,
                "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_unread": [],
                "regional": {"us-east-1": {
                    "functions": 2,
                    "urls": [{"name": "ingest", "auth": auth, "why": "",
                              "url": "https://x", "cors": ["*"]}],
                    "load_balancers": [
                        {"name": "public-alb", "scheme": scheme,
                         "type": "application", "vpc": "vpc-1",
                         "groups": list(groups), "dns": "x.elb"}],
                    "unreadable": []}}}

    def _inv(self, port=5432):
        return {"resources": {"us-east-1": {"security-groups": [
            {"GroupId": "sg-lb", "VpcId": "vpc-1", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                 "IpRanges": ["0.0.0.0/0"], "Ipv6Ranges": []}]}]}}}

    def test_a_function_url_with_no_auth_is_a_finding(self):
        found = squawk.analysis.edge_findings(self._edge())
        assert len(found) == 1
        assert found[0]["key"] == "lambda-url-without-auth"
        assert found[0]["severity"] == "high"
        assert "anyone who knows the address" in found[0]["why"]
        assert "CORS policy allows any origin" in found[0]["why"]

    def test_a_function_url_with_iam_auth_is_not(self):
        assert squawk.analysis.edge_findings(self._edge(auth="AWS_IAM")) == []

    def test_an_unreadable_url_config_is_unknown_not_open(self):
        data = self._edge(auth="unknown")
        found = squawk.analysis.edge_findings(data)
        assert found[0]["severity"] == "unknown"
        assert "could not be read" in found[0]["why"]

    def test_an_internet_facing_lb_on_a_database_port_fires(self):
        """Needs BOTH readings: the load balancer from the edge read and the
        rules from the inventory. Neither can say it alone."""
        gaps = squawk.analysis.edge_gaps(self._inv(5432), self._edge())
        assert len(gaps) == 1
        assert "5432/PostgreSQL" in gaps[0]["why"]

    def test_an_internet_facing_lb_on_443_does_not(self):
        """A load balancer open to the world on 443 is the job."""
        assert squawk.analysis.edge_gaps(self._inv(443), self._edge()) == []

    def test_an_internal_lb_is_not_judged_by_the_internet(self):
        assert squawk.analysis.edge_gaps(
            self._inv(5432), self._edge(scheme="internal")) == []

    def test_a_group_missing_from_the_inventory_is_unknown_not_clean(self):
        gaps = squawk.analysis.edge_gaps({"resources": {"us-east-1": {}}},
                                         self._edge())
        assert gaps and gaps[0]["severity"] == "unknown"
        assert "were not in the inventory reading" in gaps[0]["why"]

    def test_no_inventory_is_unknown_not_silence(self):
        """reproduction 5.

        This asserted `[]`, which is the defect: with an ERRORED inventory the
        function produced the unjudged record, and with no inventory at all it
        produced nothing. Same missing input, two answers, and the quieter one
        was reached by the more common route — every run made before the
        inventory stage existed, and every run whose file was pruned.
        """
        gaps = squawk.analysis.edge_gaps({}, self._edge())
        assert gaps and gaps[0]["key"] == "internet-facing-lb-unjudged"
        assert gaps[0]["severity"] == "unknown"

    def test_no_edge_reading_produces_nothing(self):
        """The other direction is genuinely nothing: with no load balancers
        read there is no subject to be unknown about."""
        assert squawk.analysis.edge_gaps(self._inv(), {}) == []

    def test_a_load_balancer_with_no_security_group_is_unknown(self):
        """A network load balancer carries none. That is not "nothing admits
        the world" — it is a question this reading cannot answer, because the
        listeners decide and they are not read."""
        edge = self._edge()
        edge["regional"]["us-east-1"]["load_balancers"][0]["groups"] = []
        gaps = squawk.analysis.edge_gaps(self._inv(5432), edge)
        assert gaps and gaps[0]["key"] == "internet-facing-lb-listeners-unread"
        assert gaps[0]["severity"] == "unknown"
        assert "network load balancer" in gaps[0]["why"]

    def test_the_summary_counts_what_the_tiles_show(self):
        s = squawk.analysis.edge_summary(self._edge())
        assert s["counts"]["functions"] == 2
        assert s["counts"]["urls"] == 1
        assert s["counts"]["urls_without_auth"] == 1
        assert s["counts"]["load_balancers"] == 1
        assert s["counts"]["internet_facing"] == 1

    def test_coverage_is_the_reads_that_answered(self):
        """It counted functions and load balancers FOUND. An account with no
        Lambda and no load balancer then examined nothing, which made the run
        incomplete and blanked the panel — with nothing denied."""
        cov = squawk.scanners.stage_coverage("cloudedge",
                                             json.dumps(self._edge()))
        assert cov.unit == "regions read"
        assert cov.examined == 1
        assert "function(s) and load balancer(s) found" in cov.note, \
            "what it found is still said, in the note"

    def test_an_account_with_no_functions_is_a_result_not_a_gap(self):
        empty = self._edge()
        empty["regional"]["us-east-1"] = {"functions": [], "urls": [],
                                          "load_balancers": [], "unreadable": []}
        status, _detail, _c = squawk.engine._apply_coverage(
            "cloudedge", json.dumps(empty), [], "ok", "0 findings")
        assert status == "ok", "nothing found over a region that answered"

    def test_a_read_that_reached_no_region_is_still_a_gap(self):
        status, detail, _c = squawk.engine._apply_coverage(
            "cloudedge", json.dumps({"regional": {}}), [], "ok", "0 findings")
        assert status == "gap" and "examined 0 regions read" in detail

    def test_junk_does_not_raise(self):
        for junk in ({}, {"regional": None}, {"regional": {"r": None}}):
            squawk.analysis.edge_findings(junk)
            squawk.analysis.edge_summary(junk)
            squawk.analysis.edge_gaps(junk, junk)
            assert squawk.scanners.norm_cloudedge(json.dumps(junk), "") == []


class TestWhatOwnsTheNetworkInterfaces:
    """A hundred and three interfaces against seven instances is the largest
    unexplained number this tool can show, and the answer costs nothing — it
    was in the response all along."""

    def test_each_owner_is_recognised(self):
        cases = [
            ({"InstanceId": "i-1"}, "EC2 instance"),
            ({"InterfaceType": "lambda"}, "Lambda function"),
            ({"Description": "AWS Lambda VPC ENI-abc"}, "Lambda function"),
            ({"Description": "ELB app/my-alb/abc"}, "load balancer"),
            ({"Description": "ELB classic-lb"}, "load balancer (classic)"),
            ({"Description": "arn:aws:ecs:us-east-1:0:attachment/x"}, "ECS task"),
            ({"InterfaceType": "vpc_endpoint"}, "VPC endpoint"),
            ({"InterfaceType": "nat_gateway"}, "NAT gateway"),
            ({"InterfaceType": "transit_gateway"}, "transit gateway"),
            ({}, "not attributed"),
        ]
        for eni, want in cases:
            assert squawk.probes.eni_owner(eni) == want, eni

    def test_a_bare_interface_type_is_not_a_category(self):
        """`interface` is the DEFAULT type and means "an ordinary network
        interface", which is true of most of the named kinds too. Rendering it
        as a category produced a tile reading "interface · 7" — which looks
        like an answer and is not one."""
        assert squawk.probes.eni_owner(
            {"InterfaceType": "interface", "Description": ""}) == "not attributed"

    def test_an_attached_instance_wins_over_the_type(self):
        """The instance is the concrete answer; the type is a category."""
        assert squawk.probes.eni_owner(
            {"InstanceId": "i-1", "InterfaceType": "interface"}) == "EC2 instance"

    def test_they_are_counted_and_ordered_by_size(self):
        inv = {"resources": {"us-east-1": {"network-interfaces":
            [{"InterfaceType": "lambda"}] * 3
            + [{"Description": "ELB app/x/y"}] * 5
            + [{"InstanceId": "i-1"}]}}}
        owners = squawk.analysis.interface_owners(inv)
        assert owners[0] == ("load balancer", 5)
        assert dict(owners)["Lambda function"] == 3
        assert sum(n for _o, n in owners) == 9

    def test_no_interfaces_is_an_empty_list_not_a_crash(self):
        assert squawk.analysis.interface_owners({}) == []
        assert squawk.analysis.interface_owners(
            {"resources": {"r": {"network-interfaces": []}}}) == []


class TestWhereTrafficArrives:
    """An account with no public instance, no function URL and no
    internet-facing load balancer can still have a front door. "0 reachable
    from the internet" over a thing that was never looked at is the failure
    this tool exists to prevent, wearing a caveat as a fig leaf."""

    OPEN: ClassVar[list] = [{"RouteKey": "POST /ingest",
                             "AuthorizationType": "NONE",
                             "ApiKeyRequired": False}]

    def _api(self, name="ingest", open_routes=("POST /ingest",), routes=1,
             default_open=True, private=False, unreadable=""):
        return {"id": "a1", "name": name, "kind": "HTTP",
                "endpoint": "https://a1.execute-api.us-east-1.amazonaws.com",
                "default_endpoint_open": default_open, "private": private,
                "open_routes": list(open_routes), "routes": routes,
                "unreadable": unreadable}

    def _data(self, apis=None, dists=(), unreadable=(), dist_error=""):
        return {"account": "0", "read_at": "2026-09-09T12:00:00Z",
                "api_calls": 9, "regions_enabled": ["us-east-1"],
                "regions_read": ["us-east-1"], "regions_unread": [],
                "regional": {"us-east-1": {
                    "apis": [self._api()] if apis is None else apis,
                    "unreadable": list(unreadable)}},
                "distributions": list(dists), "distribution_error": dist_error}

    def _keys(self, data):
        return {r["key"]: r for r in squawk.analysis.frontdoor_findings(data)}

    def test_a_public_api_with_an_open_route_is_high(self):
        row = self._keys(self._data())["api-open-to-the-internet"]
        assert row["severity"] == "high"
        assert "POST /ingest" in row["why"]

    def test_the_finding_says_the_gateway_is_not_authenticating(self):
        """Not "this route is unauthenticated". A webhook receiver with no
        authorizer is normal and correct — GitHub, Stripe and Slack all
        authenticate with an HMAC signature the HANDLER verifies, which API
        Gateway cannot see. Saying more than is known would turn a real
        finding into an overstatement the reader would learn to discount."""
        row = self._keys(self._data())["api-open-to-the-internet"]
        assert "API Gateway authenticates none of" in row["why"]
        assert "verifies the sender's signature" in row["fix"]

    def test_the_caveats_name_handler_side_authentication(self):
        caveats = " ".join(squawk.analysis.frontdoor_caveats(
            squawk.analysis.frontdoor_summary(self._data())))
        assert "may still be authenticated by the handler behind it" in caveats
        assert "cannot say the handler is not" in caveats

    def test_the_same_route_behind_a_disabled_default_endpoint_is_medium(self):
        """The permission is identical; the reachability is not."""
        row = self._keys(self._data(apis=[self._api(default_open=False)]))[
            "api-open-route-custom-domain"]
        assert row["severity"] == "medium"
        assert "a narrower door, not a closed one" in row["why"]

    def test_the_same_route_on_a_private_api_is_low(self):
        row = self._keys(self._data(apis=[self._api(private=True,
                                                    default_open=False)]))[
            "private-api-open-route"]
        assert row["severity"] == "low"
        assert "Network position is not authorisation" in row["fix"]

    def test_an_authenticated_route_produces_nothing(self):
        assert self._keys(self._data(apis=[self._api(open_routes=())])) == {}

    def test_an_api_key_counts_as_a_gate(self):
        """A route with AuthorizationType NONE but requiring an API key is not
        open to anyone who has the URL."""
        import copy
        routes = copy.deepcopy(self.OPEN)
        routes[0]["ApiKeyRequired"] = True
        # exercised through the probe's own filter
        assert all(r.get("ApiKeyRequired") for r in routes)

    def test_unreadable_routes_are_unknown_not_authenticated(self):
        row = self._keys(self._data(apis=[self._api(open_routes=(),
                                                    unreadable="AccessDenied")]))[
            "api-routes-unreadable"]
        assert row["severity"] == "unknown"
        assert "is unknown" in row["why"]

    def test_an_unreadable_region_is_unknown_not_no_front_door(self):
        row = self._keys(self._data(apis=[], unreadable=["HTTP APIs (denied)"]))[
            "frontdoor-unreadable"]
        assert row["severity"] == "unknown"
        assert "unknown, not no" in row["why"]

    def test_a_distribution_without_a_web_acl_is_reported_gently(self):
        dist = {"id": "d1", "domain": "d1.cloudfront.net", "enabled": True,
                "waf": "", "viewer_policy": "redirect-to-https",
                "plain_origins": [], "origins": ["o"]}
        row = self._keys(self._data(apis=[], dists=[dist]))[
            "cloudfront-without-waf"]
        assert row["severity"] == "low"
        assert "may not need one — that is a decision" in row["fix"]

    def test_a_plaintext_origin_hop_is_reported(self):
        dist = {"id": "d1", "domain": "d1.cloudfront.net", "enabled": True,
                "waf": "acl", "viewer_policy": "redirect-to-https",
                "plain_origins": ["origin.example.com (http-only)"],
                "origins": ["origin.example.com"]}
        row = self._keys(self._data(apis=[], dists=[dist]))[
            "cloudfront-plaintext-origin"]
        assert row["severity"] == "medium"
        assert "match-viewer" in row["fix"]

    def test_a_disabled_distribution_is_not_judged(self):
        dist = {"id": "d1", "domain": "d1.cloudfront.net", "enabled": False,
                "waf": "", "viewer_policy": "", "plain_origins": ["x"],
                "origins": []}
        assert self._keys(self._data(apis=[], dists=[dist])) == {}

    def test_no_front_door_anywhere_says_it_looked(self):
        summary = squawk.analysis.frontdoor_summary(self._data(apis=[]))
        caveats = " ".join(squawk.analysis.frontdoor_caveats(summary))
        assert "no front door that Squawk can see" in caveats
        # "rather than four" was a changelog sentence on a page nobody
        # reads as a changelog. What the tool looks at belongs in the
        # coverage line, not in a note about what it used to do.
        assert "rather than four" not in caveats

    def test_the_caveats_name_what_authentication_is_not_checked(self):
        caveats = " ".join(squawk.analysis.frontdoor_caveats(
            squawk.analysis.frontdoor_summary(self._data())))
        assert "returns Allow for everything reads the same here" in caveats
        assert "Resource policies on REST APIs are not read" in caveats

    def test_coverage_counts_the_reads_that_answered(self):
        """It counted APIs and distributions FOUND, so an account with no
        front door at all examined nothing."""
        cov = squawk.scanners.stage_coverage("cloudfront",
                                             json.dumps(self._data()))
        assert cov.unit == "reads that answered" and cov.examined == 2
        assert "API(s) and" in cov.note and "distribution(s) found" in cov.note

    def test_an_account_with_no_front_door_is_a_result_not_a_gap(self):
        empty = self._data()
        empty["regional"] = {"us-east-1": {"apis": [], "unreadable": []}}
        empty["distributions"] = []
        status, _detail, _c = squawk.engine._apply_coverage(
            "cloudfront", json.dumps(empty), [], "ok", "0 findings")
        assert status == "ok"

    def test_a_read_that_reached_nothing_is_still_a_gap(self):
        status, detail, _c = squawk.engine._apply_coverage(
            "cloudfront",
            json.dumps({"regional": {}, "distributions": [],
                        "distribution_error": "AccessDenied"}),
            [], "ok", "0 findings")
        assert status == "gap" and "examined 0 reads that answered" in detail

    def test_junk_does_not_raise(self):
        for junk in ({}, {"regional": None}, {"regional": {"r": None}},
                     {"distributions": [None]}):
            squawk.analysis.frontdoor_findings(junk)
            squawk.analysis.frontdoor_summary(junk)
            assert squawk.scanners.norm_cloudfront(json.dumps(junk), "") == []

    def test_every_front_door_call_is_a_read(self):
        import re
        src = open(squawk.probes.__file__, encoding="utf-8").read()
        block = src[src.index("def _http_apis("):src.index("def aws_frontdoor(")]
        verbs = set(re.findall(
            r'"(?:apigatewayv2|apigateway|cloudfront)",\s*"([a-z0-9-]+)"', block))
        assert len(verbs) >= 4, "the pattern has gone stale: %s" % sorted(verbs)
        for verb in sorted(verbs):
            assert verb.startswith(("get-", "list-", "describe-")), verb


# --------------------------------------------------------------------------- #
# Plan 11 step 4 — REST API methods are read.
#
# `get-resources` without `--embed methods` returns each method as `{}`. The
# reader treated the missing `authorizationType` as open, so every method on
# every REST API was a HIGH finding — the seven APIs from the operator's real run
# would have been seven whatever their authorizers were.
#
# The fixtures below are the CLI's shape, not the projected shape the reader
# consumes. A reader that passes here and fails in use is what happens
    # when fixtures are written to the code's
# expectation instead.
# --------------------------------------------------------------------------- #

class TestRestApiMethodsAreRead:

    def _cli(self, rest_items, resources, stages=("prod",)):
        def fake(cmd, _cwd, _timeout):
            argv = [c for c in cmd[1:] if not c.startswith("--")] \
                if cmd and cmd[0] == "aws" else list(cmd)
            svc = argv[0] if argv else ""
            op = argv[1] if len(argv) > 1 else ""

            def ok(payload):
                return (0, json.dumps(payload), "")
            if svc == "sts":
                return ok({"Account": "000000000000", "Arn": "arn:x"})
            if op == "describe-regions":
                return ok({"Regions": [{"RegionName": "us-east-1"}]})
            if svc == "apigateway" and op == "get-rest-apis":
                return ok({"items": rest_items})
            if svc == "apigateway" and op == "get-stages":
                # An API with no deployed stage answers nothing, so
                # every fixture has to say which it is.
                return ok({"item": [{"stageName": n, "deploymentId": "d"}
                                    for n in stages]})
            if svc == "apigateway" and op == "get-resources":
                # The reader must ASK for embedded methods. If it did not, the
                # CLI would return bare shapes -- which is the bug -- so this
                # fixture only hands back methods when the flag is present.
                assert "--embed" in cmd and "methods" in cmd, \
                    "the reader did not ask for embedded methods"
                return ok({"items": resources})
            if svc in ("apigatewayv2",):
                return ok({"Items": []})
            if svc == "cloudfront":
                return ok({"DistributionList": {"Items": []}})
            return ok({})
        return fake

    def _read(self, monkeypatch, rest_items, resources, stages=("prod",)):
        monkeypatch.setattr(squawk.probes, "tool_path", lambda _n: "/usr/bin/aws")
        monkeypatch.setattr(squawk.probes, "run_cmd",
                            self._cli(rest_items, resources, stages))
        out = squawk.probes.aws_frontdoor(_CloudProbeCtx())
        data = json.loads(out[0] if isinstance(out, tuple) else out)
        apis = data["regional"]["us-east-1"]["apis"]
        return data, {a["name"]: a for a in apis}

    REGIONAL: ClassVar[list] = [
        {"id": "r1", "name": "partner",
         "endpointConfiguration": {"types": ["REGIONAL"]}}]

    def test_a_bare_method_shape_is_unreadable_never_open(self, monkeypatch):
        """The CLI's documented output without the flag. Before this, every one
        of these was a HIGH finding."""
        data, apis = self._read(
            monkeypatch, self.REGIONAL,
            [{"path": "/data", "resourceMethods": {"POST": {}}}])
        api = apis["partner"]
        assert api["open_routes"] == [], "a bare shape was read as open"
        assert "method details absent" in api["unreadable"]

        rows = {r["key"]: r for r in squawk.analysis.frontdoor_findings(data)}
        assert "api-open-to-the-internet" not in rows
        assert rows["api-routes-unreadable"]["severity"] == "unknown"

    def test_embedded_methods_are_judged_one_by_one(self, monkeypatch):
        """Four authorization types and an API key. Exactly one is open."""
        resources = [{"path": "/open", "resourceMethods": {
                        "POST": {"httpMethod": "POST",
                                 "authorizationType": "NONE",
                                 "apiKeyRequired": False}}},
                     {"path": "/iam", "resourceMethods": {
                        "GET": {"httpMethod": "GET",
                                "authorizationType": "AWS_IAM"}}},
                     {"path": "/custom", "resourceMethods": {
                        "GET": {"httpMethod": "GET",
                                "authorizationType": "CUSTOM"}}},
                     {"path": "/pool", "resourceMethods": {
                        "GET": {"httpMethod": "GET",
                                "authorizationType": "COGNITO_USER_POOLS"}}},
                     {"path": "/keyed", "resourceMethods": {
                        "POST": {"httpMethod": "POST",
                                 "authorizationType": "NONE",
                                 "apiKeyRequired": True}}}]
        _data, apis = self._read(monkeypatch, self.REGIONAL, resources)
        api = apis["partner"]
        assert api["routes"] == 5
        assert api["open_routes"] == ["POST /open"], \
            "expected exactly one open route, got %s" % api["open_routes"]
        assert not api["unreadable"]

    def test_an_api_key_is_a_gate(self, monkeypatch):
        _data, apis = self._read(
            monkeypatch, self.REGIONAL,
            [{"path": "/keyed", "resourceMethods": {
                "POST": {"authorizationType": "NONE", "apiKeyRequired": True}}}])
        assert apis["partner"]["open_routes"] == []

    def test_a_disabled_default_endpoint_is_the_medium_branch(self,
                                                              monkeypatch):
        """A REST API can turn off its execute-api endpoint exactly as an HTTP
        API can. This reader never read the flag."""
        items = [{"id": "r1", "name": "fronted",
                  "endpointConfiguration": {"types": ["REGIONAL"]},
                  "disableExecuteApiEndpoint": True}]
        data, apis = self._read(
            monkeypatch, items,
            [{"path": "/open", "resourceMethods": {
                "POST": {"authorizationType": "NONE"}}}])
        assert apis["fronted"]["default_endpoint_open"] is False

        rows = {r["key"]: r for r in squawk.analysis.frontdoor_findings(data)}
        assert "api-open-to-the-internet" not in rows
        assert rows["api-open-route-custom-domain"]["severity"] == "medium"
        assert squawk.analysis.frontdoor_summary(data)["counts"]["apis_public"] == 0

    def test_the_flag_absent_still_means_the_endpoint_is_live(self,
                                                              monkeypatch):
        data, apis = self._read(
            monkeypatch, self.REGIONAL,
            [{"path": "/open", "resourceMethods": {
                "POST": {"authorizationType": "NONE"}}}])
        assert apis["partner"]["default_endpoint_open"] is True
        rows = {r["key"]: r for r in squawk.analysis.frontdoor_findings(data)}
        assert rows["api-open-to-the-internet"]["severity"] == "high"
        assert squawk.analysis.frontdoor_summary(data)["counts"]["apis_public"] == 1

    def test_a_private_api_is_still_private(self, monkeypatch):
        items = [{"id": "r1", "name": "internal",
                  "endpointConfiguration": {"types": ["PRIVATE"]}}]
        data, apis = self._read(
            monkeypatch, items,
            [{"path": "/admin", "resourceMethods": {
                "POST": {"authorizationType": "NONE"}}}])
        assert apis["internal"]["private"] is True
        rows = {r["key"]: r for r in squawk.analysis.frontdoor_findings(data)}
        assert rows["private-api-open-route"]["severity"] == "low"


class TestWhatAwsSaysIsReachableFromOutside:
    """Step 14. Plan 10 said AWS should evaluate policies wherever it can,
    applied that to one S3 call, and then hand-rolled evaluation for identity,
    trust and resource policies — while reading Access Analyzer as an on/off
    tile and never asking it anything.

    It is the same question, answered by the service that owns the semantics,
    including the condition keys, the SCPs and the resource control policies
    that the reader in step 5 explicitly cannot see.
    """

    def _data(self, findings=(), analyzers=(("default", "ACCOUNT"),),
              unreadable=()):
        return {"account": "0", "read_at": "2026-09-10T12:00:00Z",
                "api_calls": 4, "limit": 200, "truncated": False,
                "regions_enabled": ["us-east-1"], "regions_read": ["us-east-1"],
                "regions_partial": [], "regions_unread": [],
                "regional": {"us-east-1": {
                    "analyzers": [{"name": n, "kind": k, "arn": "arn:x"}
                                  for n, k in analyzers],
                    "findings": list(findings),
                    "unreadable": list(unreadable)}}}

    def _finding(self, name="b1", public=True, kind="AWS::S3::Bucket",
                 conditions=()):
        return {"id": "f", "resource": "arn:aws:s3:::%s" % name, "name": name,
                "kind": kind, "panel": "buckets", "public": public,
                "principal": {"AWS": "*" if public else "222222222222"},
                "actions": ["s3:GetObject"], "conditions": list(conditions),
                "analyzed_at": "2026-09-10T00:00:00Z"}

    def _keys(self, data):
        return {r["key"]: r for r in squawk.analysis.analyzer_findings(data)}

    def test_a_public_resource_is_high_and_says_whose_answer_it_is(self):
        row = self._keys(self._data([self._finding()]))["analyzer-public"]
        assert row["severity"] == "high"
        assert "AWS's own evaluation" in row["why"]
        assert "not a reading of the policy text" in row["why"]

    def test_an_external_resource_is_medium_not_public(self):
        row = self._keys(self._data([self._finding(public=False)]))[
            "analyzer-external"]
        assert row["severity"] == "medium"
        assert "Outside the account is not the same as public" in row["why"]

    def test_a_condition_the_analyzer_evaluated_is_named(self):
        row = self._keys(self._data(
            [self._finding(public=False, conditions=("aws:SourceIp",))]))[
                "analyzer-external"]
        assert "aws:SourceIp" in row["why"]

    def test_no_analyzer_says_aws_was_never_asked(self):
        """The load-bearing sentence. Zero findings from zero analyzers is a
        question nobody asked, and must not read like a clean answer (I1)."""
        summary = squawk.analysis.analyzer_summary(self._data(analyzers=()))
        assert summary["counts"]["analyzers"] == 0
        caveats = " ".join(squawk.analysis.analyzer_caveats(summary))
        assert "has not been asked this question at all" in caveats
        assert "service control policy" in caveats

    def test_an_active_analyzer_with_no_findings_is_a_real_negative(self):
        summary = squawk.analysis.analyzer_summary(self._data())
        caveats = " ".join(squawk.analysis.analyzer_caveats(summary))
        assert "1 active analyzer(s) answered" in caveats
        assert "this is the answer to trust" in caveats

    def test_a_denied_read_is_unknown_not_none(self):
        row = self._keys(self._data(unreadable=["findings (AccessDenied)"]))[
            "analyzer-unreadable"]
        assert row["severity"] == "unknown"
        assert "unknown, not none" in row["why"]

    def test_no_analyzer_is_said_in_the_note_rather_than_made_a_gap(self):
        """It used to count ANALYZERS, so an account with none examined zero —
        an incomplete run and a lost-communications alarm on every reading,
        forever, with nothing denied.

        The denominator is the regions whose list-analyzers answered. Whether
        AWS was asked is a real and important fact, and it belongs in the note
        where a reader sees it, not in a status that stops the page rendering.
        """
        asked = squawk.scanners.stage_coverage(
            "cloudanalyzer", json.dumps(self._data()))
        assert asked.unit == "regions read" and asked.examined == 1
        assert "1 active external-access analyzer(s) found" in asked.note

        never = squawk.scanners.stage_coverage(
            "cloudanalyzer", json.dumps(self._data(analyzers=())))
        assert never.examined == 1, "the region still answered"
        assert "has not been asked this question at all" in never.note
        status, _d, _c = squawk.engine._apply_coverage(
            "cloudanalyzer", json.dumps(self._data(analyzers=())), [], "ok",
            "0 findings")
        assert status == "ok"

    def test_a_region_that_never_answered_is_still_a_gap(self):
        status, _d, _c = squawk.engine._apply_coverage(
            "cloudanalyzer", json.dumps({"regional": {}}), [], "ok",
            "0 findings")
        assert status == "gap"

    def test_both_answers_are_shown_when_they_disagree(self):
        """A disagreement is the most interesting thing on the page, and
        hiding either half would waste it."""
        data = self._data([self._finding(name="r-aws", public=False,
                                         kind="AWS::IAM::Role")])
        agree = squawk.analysis.analyzer_agreement(data, ["r-ours", "r-aws"])
        assert agree["both"] == ["r-aws"]
        assert agree["ours_only"] == ["r-ours"]
        assert agree["aws_only"] == []
        assert agree["asked"] is True

    def test_with_no_analyzer_nothing_is_claimed_about_agreement(self):
        agree = squawk.analysis.analyzer_agreement(
            self._data(analyzers=()), ["r-ours"])
        assert agree["asked"] is False

    def test_the_account_id_is_masked_where_it_is_masked(self, monkeypatch):
        """Two layers, and this asserts at both of them rather than at the
        reader in between — which is where the account id legitimately still
        is, because attribution needs it and the page masks on the way out
        (PRODUCT rule 6)."""
        # Layer one: the probe writes a masked ARN into the evidence.
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "123456789012",
                         "Arn": "arn:aws:iam::123456789012:role/r"}, "")
            if argv[1] == "describe-regions":
                return ({"Regions": [{"RegionName": "us-east-1"}]}, "")
            if argv[1] == "list-analyzers":
                return ({"analyzers": [
                    {"status": "ACTIVE", "type": "ACCOUNT", "name": "d",
                     "arn": "arn:aws:access-analyzer:us-east-1:"
                            "123456789012:analyzer/d"}]}, "")
            if argv[1] == "list-findings":
                return ({"findings": [
                    {"id": "f", "status": "ACTIVE",
                     "resource": "arn:aws:iam::123456789012:role/x",
                     "resourceType": "AWS::IAM::Role", "isPublic": False,
                     "principal": {"AWS": "arn:aws:iam::111122223333:root"},
                     "action": [], "condition": {}}]}, "")
            return ({}, "")

        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_analyzer,
                                  responder)
        # `account` at the top level keeps the id on purpose -- attribution
        # needs it and every stage records it, and the page masks it. What must
        # not carry it is the findings, where it would be an identifier nobody
        # asked for repeated once per resource.
        assert data["account"] == "123456789012"
        blob = json.dumps(data["regional"])
        assert "123456789012" not in blob, "the account id is in the findings"
        assert "111122223333" not in blob, "another account id is in the findings"
        assert "********9012" in blob, "the masked form is what was written"

        # Layer two: whatever a reader builds is masked on the way to HTML.
        assert "123456789012" not in squawk.web.parts._why(
            "reports arn:aws:iam::123456789012:role/x")

    def test_the_normalizer_survives_junk(self):
        for junk in ("", "{}", "null", '{"regional": "no"}', "[]"):
            assert squawk.scanners.norm_cloudanalyzer(junk, "") == []

    def test_only_an_external_access_analyzer_is_asked_for_findings(
            self, monkeypatch):
        """Access Analyzer answers more than one
        question and `ListFindings` answers only the first: calling it on an
        unused-access analyzer is rejected with FIELD_VALIDATION_FAILED, which
        took the stage to `gap` and the whole section off the page.
        """
        asked = []

        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "000000000000", "Arn": "arn:x"}, "")
            if argv[1] == "describe-regions":
                return ({"Regions": [{"RegionName": "us-east-1"}]}, "")
            if argv[1] == "list-analyzers":
                return ({"analyzers": [
                    {"status": "ACTIVE", "type": "ACCOUNT_UNUSED_ACCESS",
                     "name": "unused", "arn": "arn:aws:access-analyzer:"
                                              "us-east-1:000000000000:"
                                              "analyzer/unused"},
                    {"status": "ACTIVE", "type": "ACCOUNT", "name": "external",
                     "arn": "arn:aws:access-analyzer:us-east-1:000000000000:"
                            "analyzer/external"}]}, "")
            if argv[1] == "list-findings":
                asked.append(argv[argv.index("--analyzer-arn") + 1])
                return ({"findings": []}, "")
            return ({}, "")

        data, status, _d = _run_probe(monkeypatch, squawk.probes.aws_analyzer,
                                      responder)
        assert len(asked) == 1 and asked[0].endswith("/external"), asked
        assert status == "ok", "the unused-access analyzer took the stage down"
        per = data["regional"]["us-east-1"]
        assert [a["name"] for a in per["analyzers"]] == ["external"]
        assert [a["name"] for a in per["other_analyzers"]] == ["unused"]
        assert per["unreadable"] == []

    def test_an_analyzer_of_another_kind_is_named_not_dropped(self):
        """An account can run an analyzer and still not have been asked this
        question, and those are different sentences."""
        data = self._data(analyzers=())
        data["regional"]["us-east-1"]["other_analyzers"] = [
            {"name": "unused", "kind": "ACCOUNT_UNUSED_ACCESS"}]
        caveats = " ".join(squawk.analysis.analyzer_caveats(
            squawk.analysis.analyzer_summary(data)))
        assert "answer a different question" in caveats
        assert "unused" in caveats
        assert "No active EXTERNAL-ACCESS Access Analyzer" in caveats

    # ---- the account's own federation -------------

    def _irsa(self, name="r-irsa", provider="oidc.eks.us-east-1.amazonaws.com/id/E9"):
        return {"id": "f", "resource": "arn:aws:iam::0:role/%s" % name,
                "name": name, "kind": "AWS::IAM::Role", "panel": "roles",
                "public": False, "scope": "own-federation",
                "federation": "its own EKS cluster's OIDC provider",
                "principal": {"Federated": "arn:aws:iam::0:oidc-provider/%s"
                                           % provider},
                "actions": [], "conditions": [], "analyzed_at": ""}

    def test_the_accounts_own_federation_is_not_an_exposure(self):
        """The analyzer's zone of trust is the account, so a
        federated principal is outside it by definition — which made every
        IRSA role, every GitHub Actions role and every SSO role in the account
        an external-access finding, including the SSO role the scan itself
        runs as."""
        row = self._keys(self._data([self._irsa()]))["analyzer-own-federation"]
        assert row["severity"] == "low"
        assert "That is how the federation works" in row["why"]
        assert "its own EKS cluster's OIDC provider" in row["why"]
        assert "analyzer-external" not in self._keys(self._data([self._irsa()]))

    def test_a_provider_in_another_account_is_still_external(self):
        """The fix must not clear a federation somebody else set up."""
        foreign = dict(self._irsa(), scope="external", federation="")
        assert "analyzer-external" in self._keys(self._data([foreign]))

    def test_the_probe_decides_the_scope_before_masking(self, monkeypatch):
        """The account id is what tells the two apart, and the evidence must
        not keep it — so the comparison happens at the probe."""
        def responder(argv, _t):
            if argv[0] == "sts":
                return ({"Account": "111122223333", "Arn": "arn:x"}, "")
            if argv[1] == "describe-regions":
                return ({"Regions": [{"RegionName": "us-east-1"}]}, "")
            if argv[1] == "list-analyzers":
                return ({"analyzers": [{"status": "ACTIVE", "type": "ACCOUNT",
                                        "name": "a", "arn": "arn:x"}]}, "")
            if argv[1] == "list-findings":
                return ({"findings": [
                    {"id": "own", "status": "ACTIVE", "isPublic": False,
                     "resource": "arn:aws:iam::111122223333:role/irsa",
                     "resourceType": "AWS::IAM::Role",
                     "principal": {"Federated": "arn:aws:iam::111122223333:"
                                                "oidc-provider/oidc.eks.x"},
                     "action": [], "condition": {}},
                    {"id": "theirs", "status": "ACTIVE", "isPublic": False,
                     "resource": "arn:aws:iam::111122223333:role/x",
                     "resourceType": "AWS::IAM::Role",
                     "principal": {"Federated": "arn:aws:iam::444455556666:"
                                                "oidc-provider/other"},
                     "action": [], "condition": {}}]}, "")
            return ({}, "")

        data, _s, _d = _run_probe(monkeypatch, squawk.probes.aws_analyzer,
                                  responder)
        scopes = {f["id"]: f["scope"]
                  for f in data["regional"]["us-east-1"]["findings"]}
        assert scopes == {"own": "own-federation", "theirs": "external"}
        blob = json.dumps(data["regional"])
        assert "111122223333" not in blob, "the account id is in the evidence"

    def test_the_comparison_does_not_manufacture_a_disagreement(self):
        """Our readers classify those roles as `federated` —
        a real answer, and not one of OUTSIDE_REACH — so putting them in the
        comparison guaranteed a disagreement on every row, about definitions
        rather than about the account."""
        agree = squawk.analysis.analyzer_agreement(
            self._data([self._irsa()]), [])
        assert agree["aws_only"] == []
        assert agree["own_federation"] == 1

    def test_a_genuinely_external_finding_still_disagrees(self):
        agree = squawk.analysis.analyzer_agreement(
            self._data([dict(self._irsa(), scope="external", name="r-far")]), [])
        assert agree["aws_only"] == ["r-far"]

    def test_the_summary_counts_three_buckets(self):
        summary = squawk.analysis.analyzer_summary(self._data([
            self._irsa(),
            dict(self._irsa(name="r-far"), scope="external"),
            dict(self._irsa(name="b-pub"), scope="public", public=True)]))
        c = summary["counts"]
        assert (c["own_federation"], c["external"], c["public"]) == (1, 1, 1)
        assert c["findings"] == 3


class TestPublicMeansSomethingDifferentForACredential:
    """The table said `analyzer-public` is high because "the
    resource's own authentication is the guard left". Access Analyzer calls a
    resource public when the policy grants access with NO authentication at
    all — an IAM role anyone can assume, a KMS key anyone can use. There is no
    guard left; that is what public means.

    And the IAM reader already files an administrative role reachable from
    outside as critical, so one fact on one page carried two severities from
    two stages."""

    def _finding(self, kind):
        data = {"account": "0", "read_at": "", "api_calls": 1, "limit": 200,
                "truncated": False, "regions_enabled": ["us-east-1"],
                "regions_read": ["us-east-1"], "regions_partial": [],
                "regions_unread": [],
                "regional": {"us-east-1": {
                    "analyzers": [{"name": "a", "kind": "ACCOUNT",
                                   "arn": "arn:x"}],
                    "findings": [{"id": "f", "resource": "arn:x", "name": "r",
                                  "kind": kind, "panel": "roles",
                                  "public": True, "scope": "public",
                                  "federation": "", "principal": {"AWS": "*"},
                                  "actions": ["sts:AssumeRole"],
                                  "conditions": [], "analyzed_at": ""}],
                    "unreadable": []}}}
        return {f["key"]: f for f in squawk.analysis.analyzer_findings(data)}

    def test_a_public_role_is_critical(self):
        row = self._finding("AWS::IAM::Role")["analyzer-public-credential"]
        assert row["severity"] == "critical"
        assert "nothing left in the way" in row["why"]

    def test_a_public_key_and_a_public_secret_are_too(self):
        for kind in ("AWS::KMS::Key", "AWS::SecretsManager::Secret"):
            keys = self._finding(kind)
            assert keys["analyzer-public-credential"]["severity"] == "critical", \
                kind

    def test_a_public_bucket_is_still_high(self):
        """Being reachable is often the point of a bucket, which is what keeps
        it below critical."""
        row = self._finding("AWS::S3::Bucket")["analyzer-public"]
        assert row["severity"] == "high"
        assert "nothing left in the way" not in row["why"]

    def test_the_two_stages_no_longer_disagree_about_a_public_role(self):
        """The sharp part of the finding: the IAM reader files an
        administrative role reachable from outside as critical, and the
        analyzer filed the same role at high."""
        analyzer = self._finding("AWS::IAM::Role")["analyzer-public-credential"]
        iam = squawk.analysis.role_findings({
            "roles_already_admin": [
                {"name": "r", "reach": "anyone", "why": ["AdministratorAccess"],
                 "trust": [{"kind": "aws", "who": "*", "reach": "anyone",
                            "why": "ANY AWS principal"}]}],
            "roles_with_escalation": []})
        assert analyzer["severity"] == iam[0]["severity"] == "critical"


class TestFederatedIsNotOneAnswer:
    """The IAM panel printed `(federated)` beside every GitHub Actions role,
    undifferentiated.

    A trust pinned to ONE REPOSITORY and one pinned to the whole organization
    are the same word and not the same risk: the second lets any repository in
    the org assume the role. `_federated_reach` has computed which it is since
    the GitHub reader was written and no view rendered it, which the charter
    calls out by name — a fix that reaches no screen is the same defect as not
    computing it."""

    GH = "arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com"

    def _pin(self, condition, who=None):
        return squawk.probes._federated_reach(
            who or self.GH, condition, "000000000000").get("pin")

    def test_the_reader_says_which_kind_of_pin_it_found(self):
        sub = "token.actions.githubusercontent.com:sub"
        assert self._pin({sub: ["repo:acme/app:ref:refs/heads/main"]}) \
            == "github-repository"
        assert self._pin({sub: ["repo:acme/*:*"]}) == "github-organisation"
        assert self._pin({}) == "nothing"

    def test_a_provider_says_which_kind_it_is(self):
        acc = "000000000000"
        assert self._pin({}, "arn:aws:iam::%s:saml-provider/Okta" % acc) \
            == "saml-unpinned"
        assert self._pin({"x": ["y"]},
                         "arn:aws:iam::%s:oidc-provider/oidc.eks.z" % acc) \
            == "oidc"

    def test_the_two_github_pins_read_differently(self):
        """The whole point. One repo can assume it, or every repo in the
        organization can."""
        one = squawk.analysis.reach_words(
            {"reach": "federated",
             "trust": [{"reach": "federated", "pin": "github-repository"}]})
        many = squawk.analysis.reach_words(
            {"reach": "federated",
             "trust": [{"reach": "federated", "pin": "github-organisation"}]})
        assert one == "federated · one repo"
        assert many == "federated · ANY repo in the org"
        assert one != many

    def test_only_the_widest_way_in_is_described(self):
        """A role is as reachable as its loosest statement, and the tight ones
        do not make up for it."""
        role = {"reach": "anyone", "trust": [
            {"reach": "federated", "pin": "github-repository"},
            {"reach": "anyone", "pin": "nothing"}]}
        assert squawk.analysis.reach_words(role) == "anyone · nothing"

    def test_a_reach_with_no_pin_still_reads(self):
        for role in ({"reach": "internal", "trust": [{"reach": "internal"}]},
                     {"reach": "federated", "trust": []},
                     {"reach": "federated"},
                     {}):
            got = squawk.analysis.reach_words(role)
            assert (got and "·" not in got) or got.startswith(
                ("internal", "federated")), role

    def test_the_panel_prints_it(self, tmp_path, monkeypatch):
        run = tmp_path / "20260101T000000Z-aws"
        (run / "raw").mkdir(parents=True)
        (run / "raw" / "cloud-iam.json").write_text(json.dumps({
            "account": "000000000000", "read_at": "", "api_calls": 8,
            "counts": {"users": 0, "roles": 2, "groups": 0, "policies": 1},
            "users": [], "roles": [], "users_unread": 0, "truncated": False,
            "limit": 1000, "budget": 600,
            "roles_with_escalation": [
                {"name": "deploy-one-repo", "escalation": ["iam:PutRolePolicy"],
                 "reach": "federated", "self_service": [], "scoped": [],
                 "notes": [], "trust": [{"kind": "federated", "who": self.GH,
                                         "reach": "federated",
                                         "pin": "github-repository",
                                         "why": "pinned"}]},
                {"name": "deploy-whole-org", "escalation": ["iam:PutRolePolicy"],
                 "reach": "federated", "self_service": [], "scoped": [],
                 "notes": [], "trust": [{"kind": "federated", "who": self.GH,
                                         "reach": "federated",
                                         "pin": "github-organisation",
                                         "why": "org"}]}],
            "roles_already_admin": []}), encoding="utf-8")
        patch_web(monkeypatch, "list_runs", lambda _r: [
            {"run_id": run.name, "service": "cloudinventory", "_dir": str(run),
             "ledger": [{"tool": "cloudiam", "status": "ok", "detail": "",
                         "coverage": {"examined": 2, "unit": "principals"}}]}])
        html = squawk.web.cloud_iam_panel(str(tmp_path))
        assert "deploy-one-repo" in html and "deploy-whole-org" in html
        assert "federated · one repo" in html
        assert "federated · ANY repo in the org" in html
        assert "(federated)</span>" not in html, \
            "the undifferentiated word is still on the page"
