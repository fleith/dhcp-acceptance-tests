"""Factory harness regressions using serialized frames and no live sockets."""

from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


STEPS = Path(__file__).resolve().parents[1] / "features" / "steps"
with patch.object(sys, "path", [str(STEPS), *sys.path]):
    import dhcpv4_factory_namespace_steps as factory


MAC = "02:11:22:33:44:55"
CLIENT_ID = b"\x00clone"
XID = 12345


def reply(scope, kind, *, address=factory.EXPECTED_ADDRESS, server=factory.SERVER_IP,
          xid=XID, extra=()):
    frame = (
        factory.Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:03")
        / factory.IP(src=server, dst=scope["giaddr"])
        / factory.UDP(sport=67, dport=67)
        / factory.BOOTP(op=2, xid=xid, chaddr=factory.mac_bytes(MAC),
                        yiaddr=address, giaddr=scope["giaddr"])
        / factory.DHCP(options=[
            ("message-type", kind), ("server_id", server),
            (82, factory._relay_option(scope)), *extra, "end",
        ])
    )
    return factory.Ether(bytes(frame))


class FactoryPacketTests(unittest.TestCase):
    def setUp(self):
        self.context = SimpleNamespace()
        self.state = factory._state(self.context)
        self.state["scopes"] = factory._factory_scopes()
        self.scope = self.state["scopes"][0]
        self.scope["circuit_id"] = b"\xff\x00port"
        self.scope["remote_id"] = b"switch-a"
        self.offer = reply(self.scope, "offer")
        self.ack = reply(self.scope, "ack")
        self.sent = self.enterContext(patch.object(factory, "sendp"))
        self.sniffer = self.enterContext(patch.object(factory, "start_dhcp_sniffer"))
        self.enterContext(patch.object(factory, "_new_xid", return_value=XID))

    def capture(self, *windows):
        self.sniffer.side_effect = [Mock(results=packets) for packets in windows]

    def acquire(self):
        return factory._complete_dora(self.scope, MAC, CLIENT_ID)

    def test_full_window_filters_unrelated_transactions_and_echoes_binary_ids(self):
        self.capture([reply(self.scope, "nak", xid=XID + 1), self.offer],
                     [self.ack, self.ack])
        self.assertEqual(self.acquire()["address"], factory.EXPECTED_ADDRESS)
        for call in self.sniffer.call_args_list:
            self.assertIsNone(call.kwargs.get("stop_filter"))
            self.assertEqual(call.kwargs["timeout"], factory.RESPONSE_TIMEOUT)
        for call in self.sent.call_args_list:
            packet = factory.Ether(bytes(call.args[0]))
            self.assertEqual(packet[factory.BOOTP].giaddr, self.scope["giaddr"])
            self.assertEqual(factory.raw_dhcp_option_fragments(packet, 82),
                             [("options", b"\x01\x06\xff\x00port\x02\x08switch-a")])

    def test_late_conflicts_are_rejected(self):
        for message, windows in [
            ("conflicting offers", [[self.offer, reply(self.scope, "offer", address="10.40.0.101")]]),
            ("rejected", [[self.offer], [self.ack, reply(self.scope, "nak")]]),
            ("Server Identifier", [[self.offer], [self.ack, reply(self.scope, "ack", server="172.29.0.9")]]),
            ("giaddr", [[self.offer], [self.ack, reply(self.state["scopes"][1], "ack")]]),
            ("duplicated Option 82", [[self.offer], [self.ack, reply(self.scope, "ack", extra=[(82, b"bad")])]]),
        ]:
            with self.subTest(message=message):
                self.capture(*windows)
                with self.assertRaisesRegex(AssertionError, message):
                    self.acquire()

    def test_late_rebind_ack_must_also_preserve_address(self):
        self.capture([self.offer], [self.ack],
                     [self.ack, reply(self.scope, "ack", address="10.40.0.101")])
        self.state["leases"].append(self.acquire())
        with self.assertRaisesRegex(AssertionError, "rebind changed"):
            factory.step_factory_rebinds(self.context)

    def test_replay_silence_needs_a_valid_control(self):
        self.capture([], [])
        with patch.object(factory, "_new_mac", return_value=MAC):
            factory.step_mismatched_factory_scope(self.context)
        with self.assertRaisesRegex(AssertionError, "no DHCPOFFER"):
            factory.step_mismatched_factory_rejected(self.context)
        forged, control = [call.args[0] for call in self.sent.call_args_list]
        self.assertEqual(factory.dhcp_option(forged, "client_id"),
                         factory.dhcp_option(control, "client_id"))
        self.assertNotEqual(factory.raw_dhcp_option_fragments(forged, 82),
                            factory.raw_dhcp_option_fragments(control, 82))

    def test_replay_offer_fails_even_after_a_nak(self):
        self.capture([reply(self.scope, "nak"), self.offer])
        with patch.object(factory, "_new_mac", return_value=MAC):
            factory.step_mismatched_factory_scope(self.context)
        with self.assertRaisesRegex(AssertionError, "wrong trusted relay"):
            factory.step_mismatched_factory_rejected(self.context)


class FactoryLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.context = SimpleNamespace()
        self.state = factory._state(self.context)
        self.rows = []
        for scope in factory._factory_scopes():
            self.state["leases"].append({
                "scope": scope, "address": factory.EXPECTED_ADDRESS,
                "mac": MAC, "client_id": CLIENT_ID, "ack": reply(scope, "ack"),
            })
            self.rows.append({
                "factory": scope["name"], "address": factory.EXPECTED_ADDRESS,
                "state": "active", "mac": MAC, "client_id": CLIENT_ID.hex(),
                "expires_at": int(time.time()) + 3600,
            })
        self.enterContext(patch.dict(os.environ, {
            "TEST_FACTORY_LIFECYCLE_COMMAND": 'fixture --target "factory test"',
        }))
        self.run = self.enterContext(patch.object(factory.subprocess, "run"))
        self.run.side_effect = lambda *a, **kw: SimpleNamespace(stdout=json.dumps(self.rows))
        factory.step_factory_owners(self.context)

    def test_restart_requires_unchanged_absolute_expiry(self):
        factory.step_factory_restart(self.context)
        self.rows[1]["expires_at"] += 1
        with self.assertRaises(AssertionError):
            factory.step_factory_unchanged(self.context)
        self.assertEqual([call.args[0][-1] for call in self.run.call_args_list],
                         ["snapshot", "restart", "snapshot"])
        self.run.assert_called_with(["fixture", "--target", "factory test", "snapshot"],
                                    capture_output=True, text=True, check=True, timeout=30)

    def test_snapshot_rejects_invalid_evidence(self):
        initial = deepcopy(self.rows)
        for field, value in [("client_id", "AB"), ("mac", "bad"), ("state", "free"),
                             ("expires_at", 120), ("expires_at", float("inf")),
                             ("expires_at", "2099-01-01T00:00:00")]:
            with self.subTest(field=field, value=value):
                self.rows = deepcopy(initial)
                self.rows[0][field] = value
                with self.assertRaises(AssertionError):
                    factory._snapshot(self.context)
        self.rows = initial + [initial[0]]
        with self.assertRaisesRegex(AssertionError, "Duplicate lease key"):
            factory._snapshot(self.context)

    def test_decline_cannot_shorten_another_lease(self):
        self.rows[0]["state"] = "declined"
        self.rows[2]["expires_at"] -= 15
        with self.assertRaisesRegex(AssertionError, "Decline changed"):
            factory.step_factory_quarantine(self.context)

    def test_reuse_must_leave_other_factory_timers_unchanged(self):
        with patch.object(factory, "sendp"):
            factory.step_factory_release(self.context)
        self.assertEqual(self.run.call_args.args[0][-1], "settle")
        freed = self.rows.pop(0)
        factory.step_factory_release_state(self.context)
        new_id = b"\x00replacement"
        self.state["leases"].append({
            "scope": factory._factory_scopes()[0], "address": factory.EXPECTED_ADDRESS,
            "mac": MAC, "client_id": new_id,
        })
        self.rows.append(dict(freed, client_id=new_id.hex()))
        self.rows[0]["expires_at"] -= 15
        with self.assertRaisesRegex(AssertionError, "Unrelated binding"):
            factory.step_factory_owners(self.context)

    def test_ambiguous_unicast_omits_relay_identity(self):
        with patch("scapy.all.getmacbyip", return_value="02:00:00:00:00:02"), \
             patch.object(factory, "_exchange", return_value=[]) as exchange:
            factory.step_factory_ambiguous(self.context)
        packet = factory.Ether(bytes(exchange.call_args.args[0]))
        self.assertEqual(packet[factory.BOOTP].ciaddr, factory.EXPECTED_ADDRESS)
        self.assertEqual(packet[factory.BOOTP].giaddr, "0.0.0.0")
        self.assertEqual(packet[factory.IP].dst, factory.SERVER_IP)
        self.assertEqual(packet[factory.UDP].sport, 68)
        self.assertEqual(factory.raw_dhcp_option_fragments(packet, 82), [])
        self.assertEqual(factory.dhcp_option(packet, "client_id"), CLIENT_ID)
        factory.step_factory_no_ambiguous_ack(self.context)
        self.rows[2]["expires_at"] += 30
        with self.assertRaises(AssertionError):
            factory.step_factory_unchanged(self.context)

    def test_rebind_cannot_change_another_factory_even_temporarily(self):
        self.rows[1]["expires_at"] += 10
        with patch.object(factory, "_exchange", return_value=[self.state["leases"][0]["ack"]]):
            with self.assertRaisesRegex(AssertionError, "Rebinding factory-a changed"):
                factory.step_factory_rebinds(self.context)

    def test_rebound_factories_may_independently_extend_their_timers(self):
        leases = iter(self.state["leases"])

        def rebind(*args):
            lease = next(leases)
            for row in self.rows:
                if row["factory"] == lease["scope"]["name"]:
                    row["expires_at"] += 10
            return [lease["ack"]]

        with patch.object(factory, "_exchange", side_effect=rebind):
            factory.step_factory_rebinds(self.context)
        factory.step_factory_owners(self.context)
