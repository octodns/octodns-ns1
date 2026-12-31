#
#
#

from unittest import TestCase
from unittest.mock import MagicMock

from helpers import UNMANAGED, with_managed_by, without_managed_by
from ns1.rest.errors import ResourceException

from octodns.provider import SupportsException
from octodns.record import Record
from octodns.zone import Zone

from octodns_ns1 import Ns1Provider


class TestNs1ProviderUnmanaged(TestCase):
    def provider(self):
        provider = Ns1Provider('test', 'api-key', strict_supports=True)
        client = provider._client
        client.zones_retrieve = MagicMock(
            side_effect=ResourceException('server error: zone not found')
        )
        client.zones_create = MagicMock()
        client.records_create = MagicMock()
        client.records_update = MagicMock()
        client.monitors_list = MagicMock(return_value=[])
        client.monitors_create = MagicMock()
        client.notifylists_create = MagicMock()
        client.datafeed_create = MagicMock()
        return provider

    def desired(self, octodns, protocol='HTTP', geo=None):
        zone = Zone('unit.tests.', [])
        rules = [{'pool': 'iad'}]
        if geo:
            rules.insert(0, {'geos': [geo], 'pool': 'iad'})
        dynamic = Record.new(
            zone,
            'dyn',
            {
                'dynamic': {
                    'pools': {'iad': {'values': [{'value': '1.2.3.4'}]}},
                    'rules': rules,
                },
                'octodns': {'healthcheck': {'protocol': protocol}, **octodns},
                'ttl': 32,
                'type': 'A',
                'value': '1.2.3.4',
            },
            lenient=True,
        )
        zone.add_record(dynamic)
        simple = Record.new(
            zone, 'sim', {'ttl': 33, 'type': 'A', 'value': '2.3.4.5'}
        )
        zone.add_record(simple)
        return zone

    def assert_only_simple_applied(self, provider, desired):
        plan = provider.plan(desired)
        self.assertEqual(['sim'], [c.record.name for c in plan.changes])
        # monitor_regions isn't set, so a change for the dynamic record would
        # make this raise
        provider.apply(plan)
        client = provider._client
        client.records_create.assert_called_once()
        self.assertEqual(
            'sim.unit.tests', client.records_create.call_args.args[1]
        )
        client.records_update.assert_not_called()
        client.monitors_create.assert_not_called()
        client.notifylists_create.assert_not_called()
        client.datafeed_create.assert_not_called()

    @with_managed_by()
    def test_unsupported_healthcheck_protocol(self):
        for octodns in UNMANAGED:
            with self.subTest(octodns=octodns):
                provider = self.provider()
                desired = self.desired(octodns, protocol='UDP')
                self.assert_only_simple_applied(provider, desired)

        for octodns in ({}, {'included': ['test']}):
            with self.subTest(octodns=octodns):
                with self.assertRaises(SupportsException) as ctx:
                    self.provider().plan(self.desired(octodns, protocol='UDP'))
                self.assertIn('healthcheck protocol', str(ctx.exception))

    @with_managed_by()
    def test_unsupported_continent(self):
        for octodns in UNMANAGED:
            with self.subTest(octodns=octodns):
                provider = self.provider()
                desired = self.desired(octodns, geo='AN')
                self.assert_only_simple_applied(provider, desired)

        for octodns in ({}, {'included': ['test']}):
            with self.subTest(octodns=octodns):
                with self.assertRaises(SupportsException) as ctx:
                    self.provider().plan(self.desired(octodns, geo='AN'))
                self.assertIn(
                    'unsupported continent code AN', str(ctx.exception)
                )

    @with_managed_by()
    def test_extra_changes(self):
        # nothing is live, so filters and monitors are missing for the dynamic
        # record
        for octodns in UNMANAGED:
            with self.subTest(octodns=octodns):
                provider = self.provider()
                desired = self.desired(octodns)
                self.assertEqual([], provider._extra_changes(desired, []))
                self.assert_only_simple_applied(provider, desired)

        for octodns in ({}, {'included': ['test']}):
            with self.subTest(octodns=octodns):
                extra = self.provider()._extra_changes(
                    self.desired(octodns), []
                )
                self.assertEqual(['dyn'], [c.record.name for c in extra])

    @without_managed_by()
    def test_old_core(self):
        # without Record.managed_by every record is treated as managed
        for octodns in UNMANAGED:
            with self.subTest(octodns=octodns):
                provider = self.provider()
                extra = provider._extra_changes(self.desired(octodns), [])
                self.assertEqual(['dyn'], [c.record.name for c in extra])

                with self.assertRaises(SupportsException):
                    provider._process_desired_zone(
                        self.desired(octodns, protocol='UDP')
                    )
                with self.assertRaises(SupportsException):
                    provider._process_desired_zone(
                        self.desired(octodns, geo='AN')
                    )
