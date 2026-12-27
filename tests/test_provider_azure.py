#
#
#

from logging import DEBUG, INFO, getLogger
from unittest import TestCase, skipIf
from unittest.mock import Mock, call, patch

from azure.core.exceptions import HttpResponseError, ResourceNotFoundError
from azure.core.pipeline import PipelineContext, PipelineRequest
from azure.core.pipeline.policies import HttpLoggingPolicy
from azure.core.pipeline.transport import HttpRequest
from azure.identity import AzureCliCredential
from azure.mgmt.dns.models import (
    AaaaRecord,
    ARecord,
    CaaRecord,
    CnameRecord,
    MxRecord,
    NsRecord,
    PtrRecord,
    RecordSet,
    SoaRecord,
    SrvRecord,
    SubResource,
    TxtRecord,
)
from azure.mgmt.dns.models import Zone as AzureZone
from azure.mgmt.dns.v2023_07_01_preview import models as preview_models
from azure.mgmt.privatedns.models import PrivateZone as AzurePrivateZone
from azure.mgmt.trafficmanager.models import (
    AlwaysServe,
    DnsConfig,
    Endpoint,
    EndpointStatus,
    MonitorConfig,
    MonitorConfigCustomHeadersItem,
    Profile,
)
from msrestazure.azure_exceptions import CloudError

from octodns.provider import ProviderException, SupportsException
from octodns.provider.base import BaseProvider, Plan
from octodns.record import Create, Delete, Record, Update
from octodns.zone import Zone

from octodns_azure import (
    AzureException,
    AzurePrivateProvider,
    AzureProvider,
    _AzureRecord,
    _check_endswith_dot,
    _format_azure_subnets,
    _get_monitor,
    _is_tm_profile_id,
    _parse_azure_type,
    _profile_is_match,
    _root_traffic_manager_name,
)

# Released octoDNS core doesn't have DNSSEC support yet
octodns_supports_dnssec = hasattr(BaseProvider, '_dnssec_state')


class _DeferredResourceNotFoundPager:
    """Pager that raises ResourceNotFoundError on iteration (like azure ItemPaged)."""

    def __iter__(self):
        return self

    def __next__(self):
        raise ResourceNotFoundError('zone missing')


zone_public = Zone(name='unit.tests.', sub_zones=[])
octo_records = []
octo_records.append(
    Record.new(
        zone_public,
        '',
        {'ttl': 0, 'type': 'A', 'values': ['1.2.3.4', '10.10.10.10']},
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'a',
        {'ttl': 1, 'type': 'A', 'values': ['1.2.3.4', '1.1.1.1']},
    )
)
octo_records.append(
    Record.new(
        zone_public, 'aa', {'ttl': 9001, 'type': 'A', 'values': ['1.2.4.3']}
    )
)
octo_records.append(
    Record.new(
        zone_public, 'aaa', {'ttl': 2, 'type': 'A', 'values': ['1.1.1.3']}
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'aaaa1',
        {
            'ttl': 300,
            'type': 'AAAA',
            'values': [
                '2601:644:500:e210:62f8:1dff:feb8:947a',
                '2601:642:500:e210:62f8:1dff:feb8:947a',
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'aaaa2',
        {
            'ttl': 300,
            'type': 'AAAA',
            'value': '2601:644:500:e210:62f8:1dff:feb8:947a',
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'caa1',
        {
            'ttl': 9,
            'type': 'CAA',
            'value': {'flags': 0, 'tag': 'issue', 'value': 'ca.unit.tests'},
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'caa2',
        {
            'ttl': 9,
            'type': 'CAA',
            'values': [
                {'flags': 0, 'tag': 'issue', 'value': 'ca1.unit.tests'},
                {'flags': 0, 'tag': 'issue', 'value': 'ca2.unit.tests'},
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'cname',
        {'ttl': 3, 'type': 'CNAME', 'value': 'a.unit.tests.'},
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'mx1',
        {
            'ttl': 3,
            'type': 'MX',
            'values': [
                {'priority': 10, 'value': 'mx1.unit.tests.'},
                {'priority': 20, 'value': 'mx2.unit.tests.'},
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'mx2',
        {
            'ttl': 3,
            'type': 'MX',
            'values': [{'priority': 10, 'value': 'mx1.unit.tests.'}],
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        '',
        {
            'ttl': 4,
            'type': 'NS',
            'values': ['ns1.unit.tests.', 'ns2.unit.tests.'],
        },
    )
)
octo_records.append(
    Record.new(
        zone_public, 'foo', {'ttl': 5, 'type': 'NS', 'value': 'ns1.unit.tests.'}
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'ptr1',
        {'ttl': 5, 'type': 'PTR', 'value': 'ptr1.unit.tests.'},
    )
)
octo_records.append(
    Record.new(
        zone_public,
        '_srv._tcp',
        {
            'ttl': 6,
            'type': 'SRV',
            'values': [
                {
                    'priority': 10,
                    'weight': 20,
                    'port': 30,
                    'target': 'foo-1.unit.tests.',
                },
                {
                    'priority': 12,
                    'weight': 30,
                    'port': 30,
                    'target': 'foo-2.unit.tests.',
                },
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        '_srv2._tcp',
        {
            'ttl': 7,
            'type': 'SRV',
            'values': [
                {
                    'priority': 12,
                    'weight': 17,
                    'port': 1,
                    'target': 'srvfoo.unit.tests.',
                }
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'txt1',
        {'ttl': 8, 'type': 'TXT', 'value': 'txt singleton test'},
    )
)
octo_records.append(
    Record.new(
        zone_public,
        'txt2',
        {
            'ttl': 9,
            'type': 'TXT',
            'values': ['txt multiple test', 'txt multiple test 2'],
        },
    )
)

long_txt = "v=spf1 ip4:10.10.0.0/24 ip4:10.10.1.0/24 ip4:10.10.2.0/24"
long_txt += " ip4:10.10.3.0/24 ip4:10.10.4.0/24 ip4:10.10.5.0/24 "
long_txt += " 10.6.0/24 ip4:10.10.7.0/24 ip4:10.10.8.0/24 "
long_txt += " ip4:10.10.10.0/24 ip4:10.10.11.0/24 ip4:10.10.12.0/24"
long_txt += " ip4:10.10.13.0/24 ip4:10.10.14.0/24 ip4:10.10.15.0/24"
long_txt += " ip4:10.10.16.0/24 ip4:10.10.17.0/24 ip4:10.10.18.0/24"
long_txt += " ip4:10.10.19.0/24 ip4:10.10.20.0/24  ~all"
octo_records.append(
    Record.new(
        zone_public,
        'txt3',
        {'ttl': 10, 'type': 'TXT', 'values': ['txt multiple test', long_txt]},
    )
)

octo_records.append(
    Record.new(
        zone_public,
        'ptr2',
        {
            'ttl': 11,
            'type': 'PTR',
            'values': ['ptr21.unit.tests.', 'ptr22.unit.tests.'],
        },
    )
)

zone_private = Zone(name='unit.tests.', sub_zones=[])
octo_records = []
octo_records.append(
    Record.new(
        zone_private,
        '',
        {'ttl': 0, 'type': 'A', 'values': ['1.2.3.4', '10.10.10.10']},
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'a',
        {'ttl': 1, 'type': 'A', 'values': ['1.2.3.4', '1.1.1.1']},
    )
)
octo_records.append(
    Record.new(
        zone_private, 'aa', {'ttl': 9001, 'type': 'A', 'values': ['1.2.4.3']}
    )
)
octo_records.append(
    Record.new(
        zone_private, 'aaa', {'ttl': 2, 'type': 'A', 'values': ['1.1.1.3']}
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'aaaa1',
        {
            'ttl': 300,
            'type': 'AAAA',
            'values': [
                '2601:644:500:e210:62f8:1dff:feb8:947a',
                '2601:642:500:e210:62f8:1dff:feb8:947a',
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'aaaa2',
        {
            'ttl': 300,
            'type': 'AAAA',
            'value': '2601:644:500:e210:62f8:1dff:feb8:947a',
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'caa1',
        {
            'ttl': 9,
            'type': 'CAA',
            'value': {'flags': 0, 'tag': 'issue', 'value': 'ca.unit.tests'},
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'caa2',
        {
            'ttl': 9,
            'type': 'CAA',
            'values': [
                {'flags': 0, 'tag': 'issue', 'value': 'ca1.unit.tests'},
                {'flags': 0, 'tag': 'issue', 'value': 'ca2.unit.tests'},
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'cname',
        {'ttl': 3, 'type': 'CNAME', 'value': 'a.unit.tests.'},
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'mx1',
        {
            'ttl': 3,
            'type': 'MX',
            'values': [
                {'priority': 10, 'value': 'mx1.unit.tests.'},
                {'priority': 20, 'value': 'mx2.unit.tests.'},
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'mx2',
        {
            'ttl': 3,
            'type': 'MX',
            'values': [{'priority': 10, 'value': 'mx1.unit.tests.'}],
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        '',
        {
            'ttl': 4,
            'type': 'NS',
            'values': ['ns1.unit.tests.', 'ns2.unit.tests.'],
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'foo',
        {'ttl': 5, 'type': 'NS', 'value': 'ns1.unit.tests.'},
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'ptr1',
        {'ttl': 5, 'type': 'PTR', 'value': 'ptr1.unit.tests.'},
    )
)
octo_records.append(
    Record.new(
        zone_private,
        '_srv._tcp',
        {
            'ttl': 6,
            'type': 'SRV',
            'values': [
                {
                    'priority': 10,
                    'weight': 20,
                    'port': 30,
                    'target': 'foo-1.unit.tests.',
                },
                {
                    'priority': 12,
                    'weight': 30,
                    'port': 30,
                    'target': 'foo-2.unit.tests.',
                },
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        '_srv2._tcp',
        {
            'ttl': 7,
            'type': 'SRV',
            'values': [
                {
                    'priority': 12,
                    'weight': 17,
                    'port': 1,
                    'target': 'srvfoo.unit.tests.',
                }
            ],
        },
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'txt1',
        {'ttl': 8, 'type': 'TXT', 'value': 'txt singleton test'},
    )
)
octo_records.append(
    Record.new(
        zone_private,
        'txt2',
        {
            'ttl': 9,
            'type': 'TXT',
            'values': ['txt multiple test', 'txt multiple test 2'],
        },
    )
)

long_txt = "v=spf1 ip4:10.10.0.0/24 ip4:10.10.1.0/24 ip4:10.10.2.0/24"
long_txt += " ip4:10.10.3.0/24 ip4:10.10.4.0/24 ip4:10.10.5.0/24 "
long_txt += " 10.6.0/24 ip4:10.10.7.0/24 ip4:10.10.8.0/24 "
long_txt += " ip4:10.10.10.0/24 ip4:10.10.11.0/24 ip4:10.10.12.0/24"
long_txt += " ip4:10.10.13.0/24 ip4:10.10.14.0/24 ip4:10.10.15.0/24"
long_txt += " ip4:10.10.16.0/24 ip4:10.10.17.0/24 ip4:10.10.18.0/24"
long_txt += " ip4:10.10.19.0/24 ip4:10.10.20.0/24  ~all"
octo_records.append(
    Record.new(
        zone_private,
        'txt3',
        {'ttl': 10, 'type': 'TXT', 'values': ['txt multiple test', long_txt]},
    )
)

octo_records.append(
    Record.new(
        zone_private,
        'ptr2',
        {
            'ttl': 11,
            'type': 'PTR',
            'values': ['ptr21.unit.tests.', 'ptr22.unit.tests.'],
        },
    )
)

azure_records = []
_base0 = _AzureRecord('TestAzure', octo_records[0])
_base0.zone_name = 'unit.tests'
_base0.relative_record_set_name = '@'
_base0.record_type = 'A'
_base0.params['ttl'] = 0
_base0.params['a_records'] = [
    ARecord(ipv4_address='1.2.3.4'),
    ARecord(ipv4_address='10.10.10.10'),
]
azure_records.append(_base0)

_base1 = _AzureRecord('TestAzure', octo_records[1])
_base1.zone_name = 'unit.tests'
_base1.relative_record_set_name = 'a'
_base1.record_type = 'A'
_base1.params['ttl'] = 1
_base1.params['a_records'] = [
    ARecord(ipv4_address='1.2.3.4'),
    ARecord(ipv4_address='1.1.1.1'),
]
azure_records.append(_base1)

_base2 = _AzureRecord('TestAzure', octo_records[2])
_base2.zone_name = 'unit.tests'
_base2.relative_record_set_name = 'aa'
_base2.record_type = 'A'
_base2.params['ttl'] = 9001
_base2.params['a_records'] = ARecord(ipv4_address='1.2.4.3')
azure_records.append(_base2)

_base3 = _AzureRecord('TestAzure', octo_records[3])
_base3.zone_name = 'unit.tests'
_base3.relative_record_set_name = 'aaa'
_base3.record_type = 'A'
_base3.params['ttl'] = 2
_base3.params['a_records'] = ARecord(ipv4_address='1.1.1.3')
azure_records.append(_base3)

_base4 = _AzureRecord('TestAzure', octo_records[4])
_base4.zone_name = 'unit.tests'
_base4.relative_record_set_name = 'aaaa1'
_base4.record_type = 'AAAA'
_base4.params['ttl'] = 300
aaaa1 = AaaaRecord(ipv6_address='2601:644:500:e210:62f8:1dff:feb8:947a')
aaaa2 = AaaaRecord(ipv6_address='2601:642:500:e210:62f8:1dff:feb8:947a')
_base4.params['aaaa_records'] = [aaaa1, aaaa2]
azure_records.append(_base4)

_base5 = _AzureRecord('TestAzure', octo_records[5])
_base5.zone_name = 'unit.tests'
_base5.relative_record_set_name = 'aaaa2'
_base5.record_type = 'AAAA'
_base5.params['ttl'] = 300
_base5.params['aaaa_records'] = [aaaa1]
azure_records.append(_base5)

_base6 = _AzureRecord('TestAzure', octo_records[6])
_base6.zone_name = 'unit.tests'
_base6.relative_record_set_name = 'caa1'
_base6.record_type = 'CAA'
_base6.params['ttl'] = 9
_base6.params['caa_records'] = [
    CaaRecord(flags=0, tag='issue', value='ca.unit.tests')
]
azure_records.append(_base6)

_base7 = _AzureRecord('TestAzure', octo_records[7])
_base7.zone_name = 'unit.tests'
_base7.relative_record_set_name = 'caa2'
_base7.record_type = 'CAA'
_base7.params['ttl'] = 9
_base7.params['caa_records'] = [
    CaaRecord(flags=0, tag='issue', value='ca1.unit.tests'),
    CaaRecord(flags=0, tag='issue', value='ca2.unit.tests'),
]
azure_records.append(_base7)

_base8 = _AzureRecord('TestAzure', octo_records[8])
_base8.zone_name = 'unit.tests'
_base8.relative_record_set_name = 'cname'
_base8.record_type = 'CNAME'
_base8.params['ttl'] = 3
_base8.params['cname_record'] = CnameRecord(cname='a.unit.tests.')
azure_records.append(_base8)

_base9 = _AzureRecord('TestAzure', octo_records[9])
_base9.zone_name = 'unit.tests'
_base9.relative_record_set_name = 'mx1'
_base9.record_type = 'MX'
_base9.params['ttl'] = 3
_base9.params['mx_records'] = [
    MxRecord(preference=10, exchange='mx1.unit.tests.'),
    MxRecord(preference=20, exchange='mx2.unit.tests.'),
]
azure_records.append(_base9)

_base10 = _AzureRecord('TestAzure', octo_records[10])
_base10.zone_name = 'unit.tests'
_base10.relative_record_set_name = 'mx2'
_base10.record_type = 'MX'
_base10.params['ttl'] = 3
_base10.params['mx_records'] = [
    MxRecord(preference=10, exchange='mx1.unit.tests.')
]
azure_records.append(_base10)

_base11 = _AzureRecord('TestAzure', octo_records[11])
_base11.zone_name = 'unit.tests'
_base11.relative_record_set_name = '@'
_base11.record_type = 'NS'
_base11.params['ttl'] = 4
_base11.params['ns_records'] = [
    NsRecord(nsdname='ns1.unit.tests.'),
    NsRecord(nsdname='ns2.unit.tests.'),
]
azure_records.append(_base11)

_base12 = _AzureRecord('TestAzure', octo_records[12])
_base12.zone_name = 'unit.tests'
_base12.relative_record_set_name = 'foo'
_base12.record_type = 'NS'
_base12.params['ttl'] = 5
_base12.params['ns_records'] = [NsRecord(nsdname='ns1.unit.tests.')]
azure_records.append(_base12)

_base13 = _AzureRecord('TestAzure', octo_records[13])
_base13.zone_name = 'unit.tests'
_base13.relative_record_set_name = 'ptr1'
_base13.record_type = 'PTR'
_base13.params['ttl'] = 5
_base13.params['ptr_records'] = [PtrRecord(ptrdname='ptr1.unit.tests.')]
azure_records.append(_base13)

_base14 = _AzureRecord('TestAzure', octo_records[14])
_base14.zone_name = 'unit.tests'
_base14.relative_record_set_name = '_srv._tcp'
_base14.record_type = 'SRV'
_base14.params['ttl'] = 6
_base14.params['srv_records'] = [
    SrvRecord(priority=10, weight=20, port=30, target='foo-1.unit.tests.'),
    SrvRecord(priority=12, weight=30, port=30, target='foo-2.unit.tests.'),
]
azure_records.append(_base14)

_base15 = _AzureRecord('TestAzure', octo_records[15])
_base15.zone_name = 'unit.tests'
_base15.relative_record_set_name = '_srv2._tcp'
_base15.record_type = 'SRV'
_base15.params['ttl'] = 7
_base15.params['srv_records'] = [
    SrvRecord(priority=12, weight=17, port=1, target='srvfoo.unit.tests.')
]
azure_records.append(_base15)

_base16 = _AzureRecord('TestAzure', octo_records[16])
_base16.zone_name = 'unit.tests'
_base16.relative_record_set_name = 'txt1'
_base16.record_type = 'TXT'
_base16.params['ttl'] = 8
_base16.params['txt_records'] = [TxtRecord(value=['txt singleton test'])]
azure_records.append(_base16)

_base17 = _AzureRecord('TestAzure', octo_records[17])
_base17.zone_name = 'unit.tests'
_base17.relative_record_set_name = 'txt2'
_base17.record_type = 'TXT'
_base17.params['ttl'] = 9
_base17.params['txt_records'] = [
    TxtRecord(value=['txt multiple test']),
    TxtRecord(value=['txt multiple test 2']),
]
azure_records.append(_base17)

long_txt_az1 = "v=spf1 ip4:10.10.0.0/24 ip4:10.10.1.0/24 ip4:10.10.2.0/24"
long_txt_az1 += " ip4:10.10.3.0/24 ip4:10.10.4.0/24 ip4:10.10.5.0/24 "
long_txt_az1 += " 10.6.0/24 ip4:10.10.7.0/24 ip4:10.10.8.0/24 "
long_txt_az1 += " ip4:10.10.10.0/24 ip4:10.10.11.0/24 ip4:10.10.12.0/24"
long_txt_az1 += " ip4:10.10.13.0/24 ip4:10.10.14.0/24 ip4:10.10."
long_txt_az2 = "15.0/24 ip4:10.10.16.0/24 ip4:10.10.17.0/24 ip4:10.10.18.0/24"
long_txt_az2 += " ip4:10.10.19.0/24 ip4:10.10.20.0/24  ~all"
_base18 = _AzureRecord('TestAzure', octo_records[18])
_base18.zone_name = 'unit.tests'
_base18.relative_record_set_name = 'txt3'
_base18.record_type = 'TXT'
_base18.params['ttl'] = 10
_base18.params['txt_records'] = [
    TxtRecord(value=['txt multiple test']),
    TxtRecord(value=[long_txt_az1, long_txt_az2]),
]
azure_records.append(_base18)

_base19 = _AzureRecord('TestAzure', octo_records[19])
_base19.zone_name = 'unit.tests'
_base19.relative_record_set_name = 'ptr2'
_base19.record_type = 'PTR'
_base19.params['ttl'] = 11
_base19.params['ptr_records'] = [
    PtrRecord(ptrdname='ptr21.unit.tests.'),
    PtrRecord(ptrdname='ptr22.unit.tests.'),
]
azure_records.append(_base19)


class Test_AzureRecord(TestCase):
    def test_azure_record(self):
        assert len(azure_records) == len(octo_records)
        for i in range(len(azure_records)):
            octo = _AzureRecord('TestAzure', octo_records[i])
            assert azure_records[i]._equals(octo)


class Test_DynamicAzureRecord(TestCase):
    def test_azure_record(self):
        tm_profile = Profile()
        data = {
            'ttl': 60,
            'type': 'CNAME',
            'value': 'default.unit.tests.',
            'dynamic': {
                'pools': {
                    'one': {
                        'values': [{'value': 'one.unit.tests.', 'weight': 1}],
                        'fallback': 'two',
                    },
                    'two': {
                        'values': [{'value': 'two.unit.tests.', 'weight': 1}]
                    },
                },
                'rules': [{'geos': ['AF'], 'pool': 'one'}, {'pool': 'two'}],
            },
        }
        octo_record = Record.new(zone_public, 'foo', data)
        azure_record = _AzureRecord(
            'TestAzure', octo_record, traffic_manager=tm_profile
        )
        self.assertEqual(azure_record.zone_name, zone_public.name[:-1])
        self.assertEqual(azure_record.relative_record_set_name, 'foo')
        self.assertEqual(azure_record.record_type, 'CNAME')
        self.assertEqual(azure_record.params['ttl'], 60)
        self.assertEqual(azure_record.params['target_resource'], tm_profile)


class Test_ParseAzureType(TestCase):
    def test_parse_azure_type(self):
        for expected, test in [
            ['A', 'Microsoft.Network/dnszones/A'],
            ['AAAA', 'Microsoft.Network/dnszones/AAAA'],
            ['NS', 'Microsoft.Network/dnszones/NS'],
            ['MX', 'Microsoft.Network/dnszones/MX'],
        ]:
            self.assertEqual(expected, _parse_azure_type(test))


class Test_IsTmProfileId(TestCase):
    def test_is_tm_profile_id(self):
        self.assertTrue(
            _is_tm_profile_id(
                '/subscriptions/s/resourceGroups/rg/providers/'
                'Microsoft.Network/trafficManagerProfiles/foo'
            )
        )
        # case-insensitive
        self.assertTrue(
            _is_tm_profile_id(
                '/subscriptions/s/resourceGroups/rg/PROVIDERS/'
                'microsoft.network/TRAFFICMANAGERPROFILES/foo'
            )
        )
        # an alias to something else entirely, e.g. a Front Door endpoint
        self.assertFalse(
            _is_tm_profile_id(
                '/subscriptions/123456/resourceGroups/rg/providers/'
                'Microsoft.Cdn/profiles/prdglobal-redirect/afdEndpoints/'
                'wwwexamplecom'
            )
        )


class Test_CheckEndswithDot(TestCase):
    def test_check_endswith_dot(self):
        for expected, test in [
            ['a.', 'a'],
            ['a.', 'a.'],
            ['foo.bar.', 'foo.bar.'],
            ['foo.bar.', 'foo.bar'],
        ]:
            self.assertEqual(expected, _check_endswith_dot(test))


class Test_RootTrafficManagerName(TestCase):
    def test_root_traffic_manager_name(self):
        test = Record.new(
            zone_public,
            'foo',
            data={'ttl': 60, 'type': 'CNAME', 'value': 'default.unit.tests.'},
        )
        self.assertEqual(_root_traffic_manager_name(test), 'foo--unit--tests')


class Test_GetMonitor(TestCase):
    def test_get_monitor(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'octodns': {
                    'healthcheck': {
                        'path': '/_ping',
                        'port': 4443,
                        'protocol': 'HTTPS',
                    }
                },
            },
        )

        monitor = _get_monitor(record)
        self.assertEqual(monitor.protocol, 'HTTPS')
        self.assertEqual(monitor.port, 4443)
        self.assertEqual(monitor.path, '/_ping')
        headers = monitor.custom_headers
        self.assertIsInstance(headers, list)
        self.assertEqual(len(headers), 1)
        headers = headers[0]
        self.assertEqual(headers.name, 'Host')
        self.assertEqual(headers.value, record.healthcheck_host())

        # test TCP monitor
        record.octodns['healthcheck']['protocol'] = 'TCP'
        monitor = _get_monitor(record)
        self.assertEqual(monitor.protocol, 'TCP')
        self.assertIsNone(monitor.custom_headers)


class Test_ProfileIsMatch(TestCase):
    def test_profile_is_match(self):
        is_match = _profile_is_match

        self.assertFalse(is_match(None, Profile()))

        # Profile object builder with default property values that can be
        # overridden for testing below
        def profile(
            name='foo-unit-tests',
            ttl=60,
            method='Geographic',
            dns_name=None,
            monitor_proto='HTTPS',
            monitor_port=4443,
            monitor_path='/_ping',
            monitor_interval=30,
            monitor_timeout=10,
            monitor_num_failures=3,
            endpoints=1,
            endpoint_name='name',
            endpoint_type='profile/nestedEndpoints',
            endpoint_status=None,
            always_serve=None,
            target='target.unit.tests',
            target_id='resource/id',
            geos=['GEO-AF'],
            subnets=['1.1.1.1'],
            weight=1,
            priority=1,
        ):
            dns = DnsConfig(relative_name=(dns_name or name), ttl=ttl)
            return Profile(
                name=name,
                traffic_routing_method=method,
                dns_config=dns,
                monitor_config=MonitorConfig(
                    protocol=monitor_proto,
                    port=monitor_port,
                    path=monitor_path,
                    interval_in_seconds=monitor_interval,
                    timeout_in_seconds=monitor_timeout,
                    tolerated_number_of_failures=monitor_num_failures,
                ),
                endpoints=[
                    Endpoint(
                        name=endpoint_name,
                        type=endpoint_type,
                        endpoint_status=endpoint_status,
                        always_serve=always_serve,
                        target=target,
                        target_resource_id=target_id,
                        geo_mapping=geos,
                        subnets=_format_azure_subnets(subnets),
                        weight=weight,
                        priority=priority,
                    )
                ]
                + [Endpoint()] * (endpoints - 1),
            )

        self.assertTrue(is_match(profile(), profile()))

        self.assertFalse(is_match(profile(), profile(name='two')))
        self.assertFalse(is_match(profile(), profile(endpoints=2)))
        self.assertFalse(is_match(profile(), profile(dns_name='two')))
        self.assertFalse(is_match(profile(), profile(monitor_proto='HTTP')))
        self.assertFalse(is_match(profile(), profile(monitor_interval=9)))
        self.assertFalse(is_match(profile(), profile(monitor_timeout=3)))
        self.assertFalse(is_match(profile(), profile(monitor_num_failures=2)))
        self.assertFalse(is_match(profile(), profile(endpoint_name='a')))
        self.assertFalse(is_match(profile(), profile(endpoint_type='b')))
        self.assertFalse(
            is_match(
                profile(), profile(endpoint_status=EndpointStatus.DISABLED)
            )
        )
        # compare always_serve if endpoint is enabled
        self.assertFalse(
            is_match(
                profile(
                    endpoint_status=EndpointStatus.ENABLED,
                    always_serve=AlwaysServe.ENABLED,
                ),
                profile(
                    endpoint_status=EndpointStatus.ENABLED,
                    always_serve=AlwaysServe.DISABLED,
                ),
            )
        )
        # always_serve shouldn't matter if endpoint is disabled
        self.assertTrue(
            is_match(
                profile(
                    endpoint_status=EndpointStatus.DISABLED,
                    always_serve=AlwaysServe.ENABLED,
                ),
                profile(
                    endpoint_status=EndpointStatus.DISABLED,
                    always_serve=AlwaysServe.DISABLED,
                ),
            )
        )
        self.assertFalse(
            is_match(profile(endpoint_type='b'), profile(endpoint_type='b'))
        )
        self.assertFalse(is_match(profile(), profile(target_id='rsrc/id2')))
        self.assertFalse(is_match(profile(), profile(geos=['IN'])))
        self.assertFalse(
            is_match(
                profile(endpoint_type='profile/externalEndpoints'),
                profile(endpoint_type='profile/externalEndpoints', geos=['IN']),
            )
        )
        self.assertFalse(
            is_match(
                profile(method='Subnet'),
                profile(method='Subnet', subnets=['2.2.2.2']),
            )
        )
        self.assertFalse(
            is_match(
                profile(method='Priority'),
                profile(method='Priority', priority=2),
            )
        )

        def wprofile(**kwargs):
            kwargs['method'] = 'Weighted'
            kwargs['endpoint_type'] = 'profile/externalEndpoints'
            return profile(**kwargs)

        self.assertFalse(is_match(wprofile(), wprofile(target='bar.unit')))
        self.assertFalse(is_match(wprofile(), wprofile(weight=3)))


class TestAzureHttpLoggingSuppression(TestCase):
    '''Exercises the real (unmocked) azure-core HttpLoggingPolicy to make
    sure passing http_logging_level=DEBUG, as octodns_azure does for its
    credential and dns clients, actually downgrades Azure's normally very
    noisy per-request/response HTTP logging from INFO to DEBUG. This is
    what regressed when azure-core >=1.40 stopped calling logger.info(...)
    (which octodns_azure used to monkey-patch to logger.debug) in favor of
    logger.log(self.http_logging_level, ...).
    '''

    def _on_request(self, logger):
        policy = HttpLoggingPolicy(logger=logger, http_logging_level=DEBUG)
        http_request = HttpRequest('GET', 'https://example.com/')
        request = PipelineRequest(http_request, PipelineContext(None))
        policy.on_request(request)

    def test_downgraded_to_debug(self):
        logger = getLogger('octodns_azure.tests.http_logging_policy.verbose')
        logger.setLevel(DEBUG)

        with self.assertLogs(logger, level=DEBUG) as cm:
            self._on_request(logger)

        self.assertTrue(cm.records)
        self.assertTrue(all(r.levelno == DEBUG for r in cm.records))

    def test_suppressed_at_default_verbosity(self):
        # at a typical application's default verbosity, INFO, Azure's
        # HTTP request/response logs should be silent once downgraded to
        # DEBUG
        logger = getLogger('octodns_azure.tests.http_logging_policy.quiet')
        logger.setLevel(INFO)

        with self.assertNoLogs(logger, level=INFO):
            self._on_request(logger)


class TestAzureDnsProvider(TestCase):
    @patch('octodns_azure.TrafficManagerManagementClient')
    @patch('octodns_azure.DnsManagementClient')
    @patch('octodns_azure.ClientSecretCredential')
    def _get_provider(self, mock_css, mock_client, mock_tm_client):
        '''Returns a mock AzureProvider object to use in testing.

        :param mock_spc: placeholder
        :type  mock_spc: str
        :param mock_client: placeholder
        :type  mock_client: str
        :param mock_tm_client: placeholder
        :type  mock_tm_client: str

        :type return: AzureProvider
        '''
        provider = AzureProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            client_status_retries=4,
            client_total_retries=42,
            strict_supports=False,
        )

        # Fetch the clients to force them to load the creds, while
        # DnsManagementClient is patched so neither is a real client
        provider.dns_client
        provider._dnssec_client
        # no DS record sets unless a test says otherwise, both clients are
        # the same mock here
        provider._dnssec_client.record_sets.list_by_type.return_value = []

        # set critical functions to return properly
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = []
        tm_sync = provider._tm_client.profiles.create_or_update

        def side_effect(rg, name, profile):
            return Profile(
                id=profile.id,
                name=profile.name,
                traffic_routing_method=profile.traffic_routing_method,
                dns_config=profile.dns_config,
                monitor_config=profile.monitor_config,
                endpoints=profile.endpoints,
            )

        tm_sync.side_effect = side_effect

        return provider

    def _get_dynamic_record(self, zone):
        return Record.new(
            zone,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [
                                {'value': 'one.unit.tests.', 'weight': 1}
                            ],
                            'fallback': 'two',
                        },
                        'two': {
                            'values': [
                                {'value': 'two1.unit.tests.', 'weight': 3},
                                {'value': 'two2.unit.tests.', 'weight': 4},
                            ],
                            'fallback': 'three',
                        },
                        'three': {
                            'values': [
                                {'value': 'three.unit.tests.', 'weight': 1}
                            ]
                        },
                    },
                    'rules': [
                        {
                            'geos': ['AF', 'EU-DE', 'NA-US-CA', 'OC'],
                            'pool': 'one',
                        },
                        {'pool': 'two'},
                    ],
                },
                'octodns': {
                    'healthcheck': {
                        'path': '/_ping',
                        'port': 4443,
                        'protocol': 'HTTPS',
                    }
                },
            },
        )

    def _get_tm_profiles(self, provider):
        sub = provider._client_subscription_id
        rg = provider._resource_group
        base_id = (
            '/subscriptions/'
            + sub
            + '/resourceGroups/'
            + rg
            + '/providers/Microsoft.Network/trafficManagerProfiles/'
        )
        prefix = 'foo--unit--tests'
        name_format = prefix + '-'
        id_format = base_id + name_format

        header = MonitorConfigCustomHeadersItem(
            name='Host', value='foo.unit.tests'
        )
        monitor = MonitorConfig(
            protocol='HTTPS',
            port=4443,
            path='/_ping',
            tolerated_number_of_failures=3,
            interval_in_seconds=30,
            timeout_in_seconds=10,
            custom_headers=[header],
        )
        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'

        profiles = [
            Profile(
                id=f'{id_format}pool-two',
                name=f'{name_format}pool-two',
                traffic_routing_method='Weighted',
                dns_config=DnsConfig(ttl=60),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='two--two1.unit.tests',
                        type=external,
                        target='two1.unit.tests',
                        weight=3,
                    ),
                    Endpoint(
                        name='two--two2.unit.tests',
                        type=external,
                        target='two2.unit.tests',
                        weight=4,
                    ),
                ],
            ),
            Profile(
                id=f'{id_format}rule-one',
                name=f'{name_format}rule-one',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(ttl=60),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=external,
                        target='one.unit.tests',
                        priority=1,
                    ),
                    Endpoint(
                        name='two',
                        type=nested,
                        target_resource_id=f'{id_format}pool-two',
                        priority=2,
                    ),
                    Endpoint(
                        name='three',
                        type=external,
                        target='three.unit.tests',
                        priority=3,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='default.unit.tests',
                        priority=4,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                id=f'{id_format}rule-two',
                name=f'{name_format}rule-two',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(ttl=60),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='two',
                        type=nested,
                        target_resource_id=f'{id_format}pool-two',
                        priority=1,
                    ),
                    Endpoint(
                        name='three',
                        type=external,
                        target='three.unit.tests',
                        priority=2,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='default.unit.tests',
                        priority=3,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                id=base_id + prefix,
                name=prefix,
                traffic_routing_method='Geographic',
                dns_config=DnsConfig(ttl=60),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        geo_mapping=['GEO-AF', 'DE', 'US-CA', 'GEO-AP'],
                        name='one',
                        type=nested,
                        target_resource_id=f'{id_format}rule-one',
                    ),
                    Endpoint(
                        geo_mapping=['WORLD'],
                        name='two',
                        type=nested,
                        target_resource_id=f'{id_format}rule-two',
                    ),
                ],
            ),
        ]

        for profile in profiles:
            profile.dns_config.relative_name = profile.name

        return profiles

    def _get_dynamic_package(self):
        '''Convenience function to setup a sample dynamic record.'''
        provider = self._get_provider()

        # setup traffic manager profiles
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = self._get_tm_profiles(provider)

        # setup zone with dynamic record
        zone = Zone(name='unit.tests.', sub_zones=[])
        record = self._get_dynamic_record(zone)
        zone.add_record(record)

        # return everything
        return provider, zone, record

    def test_populate_records(self):
        provider = self._get_provider()

        rs = []
        recordSet = RecordSet(a_records=[ARecord(ipv4_address='1.1.1.1')])
        recordSet.name, recordSet.ttl, recordSet.type = 'a1', 0, 'A'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            a_records=[
                ARecord(ipv4_address='1.1.1.1'),
                ARecord(ipv4_address='2.2.2.2'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'a2', 1, 'A'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        aaaa1 = AaaaRecord(ipv6_address='1:1ec:1::1')
        recordSet = RecordSet(aaaa_records=[aaaa1])
        recordSet.name, recordSet.ttl, recordSet.type = 'aaaa1', 2, 'AAAA'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        aaaa2 = AaaaRecord(ipv6_address='1:1ec:1::2')
        recordSet = RecordSet(aaaa_records=[aaaa1, aaaa2])
        recordSet.name, recordSet.ttl, recordSet.type = 'aaaa2', 3, 'AAAA'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            caa_records=[
                CaaRecord(flags=0, tag='issue', value='caa1.unit.tests')
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'caa1', 4, 'CAA'
        rs.append(recordSet)
        recordSet = RecordSet(
            caa_records=[
                CaaRecord(flags=0, tag='issue', value='caa1.unit.tests'),
                CaaRecord(flags=0, tag='issue', value='caa2.unit.tests'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'caa2', 4, 'CAA'
        rs.append(recordSet)
        cname1 = CnameRecord(cname='cname.unit.test.')
        recordSet = RecordSet(cname_record=cname1)
        recordSet.name, recordSet.ttl, recordSet.type = 'cname1', 5, 'CNAME'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            mx_records=[MxRecord(preference=10, exchange='mx1.unit.test.')]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'mx1', 7, 'MX'
        rs.append(recordSet)
        recordSet = RecordSet(
            mx_records=[
                MxRecord(preference=10, exchange='mx1.unit.test.'),
                MxRecord(preference=11, exchange='mx2.unit.test.'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'mx2', 8, 'MX'
        rs.append(recordSet)
        recordSet = RecordSet(ns_records=[NsRecord(nsdname='ns1.unit.test.')])
        recordSet.name, recordSet.ttl, recordSet.type = 'ns1', 9, 'NS'
        rs.append(recordSet)
        recordSet = RecordSet(
            ns_records=[
                NsRecord(nsdname='ns1.unit.test.'),
                NsRecord(nsdname='ns2.unit.test.'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'ns2', 10, 'NS'
        rs.append(recordSet)
        ptr1 = PtrRecord(ptrdname='ptr1.unit.test.')
        recordSet = RecordSet(ptr_records=[ptr1])
        recordSet.name, recordSet.ttl, recordSet.type = 'ptr1', 11, 'PTR'
        rs.append(recordSet)
        recordSet = RecordSet(
            srv_records=[
                SrvRecord(priority=1, weight=2, port=3, target='1unit.tests.')
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = '_srv1._tcp', 13, 'SRV'
        rs.append(recordSet)
        recordSet = RecordSet(
            srv_records=[
                SrvRecord(priority=1, weight=2, port=3, target='1unit.tests.'),
                SrvRecord(priority=4, weight=5, port=6, target='2unit.tests.'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = '_srv2._tcp', 14, 'SRV'
        rs.append(recordSet)
        recordSet = RecordSet(txt_records=[TxtRecord(value='sample text1')])
        recordSet.name, recordSet.ttl, recordSet.type = 'txt1', 15, 'TXT'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            txt_records=[
                TxtRecord(value='sample text1'),
                TxtRecord(value='sample text2'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'txt2', 16, 'TXT'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(soa_record=[SoaRecord()])
        recordSet.name, recordSet.ttl, recordSet.type = '', 17, 'SOA'
        rs.append(recordSet)
        long_txt = "v=spf1 ip4:10.10.0.0/24 ip4:10.10.1.0/24 ip4:10.10.2.0/24"
        long_txt += " ip4:10.10.3.0/24 ip4:10.10.4.0/24 ip4:10.10.5.0/24 "
        long_txt += " 10.6.0/24 ip4:10.10.7.0/24 ip4:10.10.8.0/24 "
        long_txt += " ip4:10.10.10.0/24 ip4:10.10.11.0/24 ip4:10.10.12.0/24"
        long_txt += " ip4:10.10.13.0/24 ip4:10.10.14.0/24 ip4:10.10.15.0/24"
        long_txt += " ip4:10.10.16.0/24 ip4:10.10.17.0/24 ip4:10.10.18.0/24"
        long_txt += " ip4:10.10.19.0/24 ip4:10.10.20.0/24  ~all"
        recordSet = RecordSet(
            txt_records=[
                TxtRecord(value='sample value1'),
                TxtRecord(value=long_txt),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'txt3', 18, 'TXT'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)

        record_list = provider.dns_client.record_sets.list_by_dns_zone
        record_list.return_value = rs

        zone_list = provider.dns_client.zones.list_by_resource_group
        zone_list.return_value = [zone_public]

        exists = provider.populate(zone_public)

        self.assertEqual(len(zone_public.records), 17)
        self.assertTrue(exists)

    def _empty_txt_zone(self):
        zone = Zone('unit.tests.', [])
        for name, values in (
            ('only', ['']),
            ('mixed', ['', 'foo', '""quoted""']),
            ('normal', ['foo']),
        ):
            zone.add_record(
                Record.new(
                    zone, name, {'ttl': 60, 'type': 'TXT', 'values': values}
                )
            )
        return zone

    def test_process_desired_zone_empty_txt_values(self):
        provider = self._get_provider()
        original = self._empty_txt_zone()

        with self.assertLogs(provider.log, level='WARNING') as logs:
            got = provider._process_desired_zone(original.copy())
        self.assertEqual(
            {'mixed': ['"quoted"', 'foo'], 'normal': ['foo']},
            {r.name: r.values for r in got.records},
        )
        output = '\n'.join(logs.output)
        self.assertIn(
            'empty TXT values not supported for only.unit.tests.; '
            'omitting record',
            output,
        )
        self.assertIn(
            'empty TXT values not supported for mixed.unit.tests.; '
            'omitting them',
            output,
        )
        # the source's records weren't modified
        self.assertEqual(
            ['', '"quoted"', 'foo'],
            next(r for r in original.records if r.name == 'mixed').values,
        )

        provider.strict_supports = True
        with self.assertRaises(SupportsException) as ctx:
            provider._process_desired_zone(original.copy())
        self.assertIn('empty TXT values not supported for', str(ctx.exception))

    def test_populate_txt_no_values(self):
        # the portal creates record sets without any values
        provider = self._get_provider()
        record_set = RecordSet(txt_records=[])
        record_set.name, record_set.ttl, record_set.type = 'txt', 60, 'TXT'
        zone = Zone('unit.tests.', [])
        record = provider._populate_record(zone, record_set, lenient=True)
        self.assertEqual([], record.values)

    def test_azure_zones(self):
        provider = self._get_provider()

        zone_list = provider.dns_client.zones.list_by_resource_group
        zone_1 = AzureZone(location='global')
        # This is far from ideal but the
        # zone constructor doesn't let me set it on creation
        zone_1.name = "zone-1"
        zone_2 = AzureZone(location='global')
        # This is far from ideal but the
        # zone constructor doesn't let me set it on creation
        zone_2.name = "zone-2"
        zone_list.return_value = [zone_1, zone_2, zone_1]

        zones = provider._azure_zones
        self.assertTrue(zone_1.name in zones)
        self.assertTrue(zone_2.name in zones)

        # This should be returning two zones since two zones are the same
        self.assertEqual(len(provider._azure_zones), 2)

    def test_list_zones(self):
        provider = self._get_provider()

        zone_list = provider.dns_client.zones.list_by_resource_group
        zone_1 = AzureZone(location='global')
        # This is far from ideal but the
        # zone constructor doesn't let me set it on creation
        zone_1.name = "other.thing"
        zone_2 = AzureZone(location='global')
        # This is far from ideal but the
        # zone constructor doesn't let me set it on creation
        zone_2.name = "alpha.com"
        zone_list.return_value = [zone_1, zone_2, zone_1]

        self.assertEqual(
            [f'{zone_2.name}.', f'{zone_1.name}.'], provider.list_zones()
        )

    def test_bad_zone_response(self):
        provider = self._get_provider()

        _get = provider.dns_client.zones.get
        _get.side_effect = CloudError(Mock(status=404), 'Azure Error')
        self.assertEqual(provider._check_zone('unit.test', create=False), None)

    def test_extra_changes(self):
        provider, existing, record = self._get_dynamic_package()

        # test simple records produce no extra changes
        desired = Zone(name=existing.name, sub_zones=[])
        simple = Record.new(
            desired,
            'simple',
            data={
                'type': record._type,
                'ttl': record.ttl,
                'value': record.value,
            },
        )
        desired.add_record(simple)
        extra = provider._extra_changes(desired, desired, [Create(simple)])
        self.assertEqual(len(extra), 0)

        # test an unchanged dynamic record produces no extra changes
        desired.add_record(record)
        extra = provider._extra_changes(existing, desired, [])
        self.assertEqual(len(extra), 0)

        # test unused TM produces the extra change for clean up
        sample_profile = self._get_tm_profiles(provider)[0]
        tm_id = provider._profile_name_to_id
        root_profile_name = _root_traffic_manager_name(record)
        extra_profile = Profile(
            id=tm_id(f'{root_profile_name}-pool-random'),
            name=f'{root_profile_name}-pool-random',
            traffic_routing_method='Weighted',
            dns_config=sample_profile.dns_config,
            monitor_config=sample_profile.monitor_config,
            endpoints=sample_profile.endpoints,
        )
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value.append(extra_profile)
        provider._populate_traffic_managers()
        extra = provider._extra_changes(existing, desired, [])
        self.assertEqual(len(extra), 1)
        extra = extra[0]
        self.assertIsInstance(extra, Update)
        self.assertEqual(extra.new, record)
        desired.remove_record(record)
        tm_list.return_value.pop()

        # test new dynamic record does not produce an extra change for it
        new_dynamic = Record.new(
            desired,
            record.name + '2',
            data={
                'type': record._type,
                'ttl': record.ttl,
                'value': record.value,
                'dynamic': record.dynamic._data(),
                'octodns': record.octodns,
            },
        )
        # test change in healthcheck by using a different port number
        update_dynamic = Record.new(
            desired,
            record.name,
            data={
                'type': record._type,
                'ttl': record.ttl,
                'value': record.value,
                'dynamic': record.dynamic._data(),
                'octodns': {
                    'healthcheck': {
                        'path': '/_ping',
                        'port': 443,
                        'protocol': 'HTTPS',
                    }
                },
            },
        )
        desired.add_record(new_dynamic)
        desired.add_record(update_dynamic)
        changes = [Create(new_dynamic)]
        extra = provider._extra_changes(existing, desired, changes)
        # implicitly asserts that new_dynamic was not added to extra changes
        # as it was already in the `changes` list
        self.assertEqual(len(extra), 1)
        extra = extra[0]
        self.assertIsInstance(extra, Update)
        self.assertEqual(extra.new, update_dynamic)

        # test dynamic record of unsupported type throws exception
        unsupported_dynamic = Record.new(
            desired,
            record.name + '3',
            data={
                'type': 'DNAME',
                'ttl': record.ttl,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': 'one.unit.tests.'}]}
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        desired.add_record(unsupported_dynamic)
        changes = [Create(unsupported_dynamic)]
        with self.assertRaises(AzureException) as ctx:
            provider._extra_changes(existing, desired, changes)
        self.assertTrue(
            str(ctx.exception).endswith('must be of type A/AAAA/CNAME')
        )
        desired.remove_record(unsupported_dynamic)

        # test colliding ATM names throws exception
        record1 = Record.new(
            desired,
            'sub.www',
            data={
                'type': record._type,
                'ttl': record.ttl,
                'value': record.value,
                'dynamic': record.dynamic._data(),
            },
        )
        record2 = Record.new(
            desired,
            'sub--www',
            data={
                'type': record._type,
                'ttl': record.ttl,
                'value': record.value,
                'dynamic': record.dynamic._data(),
            },
        )
        desired.add_record(record1)
        desired.add_record(record2)
        changes = [Create(record1), Create(record2)]
        with self.assertRaises(AzureException) as ctx:
            provider._extra_changes(existing, desired, changes)
        self.assertTrue(
            str(ctx.exception).startswith('Collision in Traffic Manager')
        )

    @patch('octodns_azure.AzureProvider._generate_traffic_managers')
    def test_extra_changes_non_last_fallback_contains_default(self, mock_gtm):
        provider = self._get_provider()

        desired = Zone(zone_public.name, sub_zones=[])
        record = Record.new(
            desired,
            'foo',
            {
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [{'value': 'one.unit.tests.'}],
                            'fallback': 'def',
                        },
                        'def': {
                            'values': [{'value': 'default.unit.tests.'}],
                            'fallback': 'two',
                        },
                        'two': {'values': [{'value': 'two.unit.tests.'}]},
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        desired.add_record(record)
        changes = [Create(record)]

        # assert that no exception is raised
        provider._extra_changes(zone_public, desired, changes)

        # simulate duplicate endpoint and assert exception
        endpoint = Endpoint(target='dup.unit.tests.')
        mock_gtm.return_value = [
            Profile(name='test-profile', endpoints=[endpoint, endpoint])
        ]
        with self.assertRaises(AzureException) as ctx:
            provider._extra_changes(zone_public, desired, changes)
        self.assertTrue('duplicate endpoint' in str(ctx.exception))

    def test_extra_changes_A_multi_defaults(self):
        provider = self._get_provider()

        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'A',
                'ttl': 60,
                'values': ['1.1.1.1', '8.8.8.8'],
                'dynamic': {
                    'pools': {'one': {'values': [{'value': '1.1.1.1'}]}},
                    'rules': [{'pool': 'one'}],
                },
            },
        )

        # test that extra changes doesn't show any changes
        desired = Zone(zone_public.name, sub_zones=[])
        desired.add_record(record)
        with self.assertRaises(AzureException) as ctx:
            provider._extra_changes(zone_public, desired, [])
        self.assertTrue('multiple top-level values' in str(ctx.exception))

    def test_generate_tm_profile(self):
        provider, zone, record = self._get_dynamic_package()
        profile_gen = provider._generate_tm_profile

        label = 'foobar'
        routing = 'Priority'
        endpoints = [
            Endpoint(target='one.unit.tests'),
            Endpoint(target_resource_id='/s/1/rg/foo/tm/foobar2'),
            Endpoint(name='invalid'),
        ]

        # invalid endpoint raises exception
        with self.assertRaises(AzureException):
            profile_gen(routing, endpoints, record, label)

        # regular test
        endpoints.pop()
        profile = profile_gen(routing, endpoints, record, label)

        # implicitly tests _profile_name_to_id
        sub = provider._client_subscription_id
        rg = provider._resource_group
        expected_name = 'foo--unit--tests-rule-foobar'
        expected_id = (
            '/subscriptions/'
            + sub
            + '/resourceGroups/'
            + rg
            + '/providers/Microsoft.Network/trafficManagerProfiles/'
            + expected_name
        )
        self.assertEqual(profile.id, expected_id)
        self.assertEqual(profile.name, expected_name)
        self.assertEqual(profile.name, profile.dns_config.relative_name)
        self.assertEqual(profile.traffic_routing_method, routing)
        self.assertEqual(profile.dns_config.ttl, record.ttl)
        self.assertEqual(len(profile.endpoints), len(endpoints))

        self.assertEqual(
            profile.endpoints[0].type,
            'Microsoft.Network/trafficManagerProfiles/externalEndpoints',
        )
        self.assertEqual(
            profile.endpoints[1].type,
            'Microsoft.Network/trafficManagerProfiles/nestedEndpoints',
        )

    def _validate_dynamic(self, record, expected_profiles):
        '''
        Takes a dynamic record as a test case and its corresponding expected profiles
        Tests that:
          1. expected profiles are generated from the given record
          2. the profiles correctly populate the same record back
          3. no extra changes are required

        This convenience method should be used to test various dynamic record test cases
        '''
        provider = self._get_provider()

        # test that traffic managers profiles are generated as expected
        profiles = provider._generate_traffic_managers(record)
        self.assertEqual(len(expected_profiles), len(profiles))
        profiles_to_compare = zip(profiles, expected_profiles)
        for have, expected in profiles_to_compare:
            self.assertTrue(_profile_is_match(have, expected))

        # check that dynamic record is populated back from profiles
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = profiles
        azrecord = RecordSet(
            ttl=60, target_resource=SubResource(id=profiles[-1].id)
        )
        azrecord.name = record.name or '@'
        azrecord.type = f'Microsoft.Network/dnszones/{record._type}'
        record2 = provider._populate_record(zone_public, azrecord, lenient=True)
        self.assertEqual(record2.dynamic._data(), record.dynamic._data())

        # test that extra changes doesn't show any changes
        desired = Zone(zone_public.name, sub_zones=[])
        desired.add_record(record)
        changes = provider._extra_changes(zone_public, desired, [])
        self.assertEqual(len(changes), 0)

    def test_dynamic_record(self):
        provider, _, record = self._get_dynamic_package()
        expected_profiles = self._get_tm_profiles(provider)
        self._validate_dynamic(record, expected_profiles)

    def test_generate_traffic_managers_middle_east(self):
        # check Asia/Middle East test case
        provider, _, record = self._get_dynamic_package()
        record.dynamic._data()['rules'][0]['geos'].append('AS')
        record.dynamic._data()['rules'][0]['geos'].sort()
        expected_profiles = self._get_tm_profiles(provider)
        expected_profiles[-1].endpoints[0].geo_mapping.extend(
            ['GEO-ME', 'GEO-AS']
        )
        self._validate_dynamic(record, expected_profiles)

    def test_populate_dynamic_middle_east(self):
        # Middle east without Asia raises exception
        provider, zone, record = self._get_dynamic_package()
        tm_suffix = _root_traffic_manager_name(record)
        tm_id = provider._profile_name_to_id
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = [
            Profile(
                id=tm_id(tm_suffix),
                name=tm_suffix,
                traffic_routing_method='Geographic',
                endpoints=[Endpoint(geo_mapping=['GEO-ME'])],
            )
        ]
        azrecord = RecordSet(
            ttl=60, target_resource=SubResource(id=tm_id(tm_suffix))
        )
        azrecord.name = record.name or '@'
        azrecord.type = f'Microsoft.Network/dnszones/{record._type}'
        with self.assertRaises(AzureException) as ctx:
            provider._populate_record(zone, azrecord)
        self.assertTrue(
            'Middle East (GEO-ME) is not supported' in str(ctx.exception)
        )

        # valid profiles with Middle East test case
        provider, zone, record = self._get_dynamic_package()
        geo_profile = provider._get_tm_for_dynamic_record(record)
        geo_profile.endpoints[0].geo_mapping.extend(['GEO-ME', 'GEO-AS'])
        record = provider._populate_record(zone, azrecord)
        self.assertIn('AS', record.dynamic.rules[0].data['geos'])
        self.assertNotIn('ME', record.dynamic.rules[0].data['geos'])

    def test_dynamic_no_geo(self):
        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'

        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': 'one.unit.tests.'}]}
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )

        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='one',
                            type=external,
                            target='one.unit.tests',
                            priority=1,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=2,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                )
            ],
        )

    def test_dynamic_fallback_is_default(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'def': {'values': [{'value': 'default.unit.tests.'}]}
                    },
                    'rules': [{'geos': ['AF'], 'pool': 'def'}],
                },
            },
            lenient=True,
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        monitor = _get_monitor(record)
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-pool-def',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-pool-def', ttl=60
                    ),
                    monitor_config=monitor,
                    endpoints=[
                        Endpoint(
                            name='def--default.unit.tests',
                            type=external,
                            target='default.unit.tests',
                            weight=1,
                        )
                    ],
                ),
                Profile(
                    name='foo--unit--tests-rule-def',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-rule-def', ttl=60
                    ),
                    monitor_config=monitor,
                    endpoints=[
                        Endpoint(
                            name='def',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-pool-def'
                            ),
                            priority=1,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=2,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                ),
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Geographic',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=monitor,
                    endpoints=[
                        Endpoint(
                            name='def',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-rule-def'
                            ),
                            geo_mapping=['GEO-AF'],
                        )
                    ],
                ),
            ],
        )

    def test_dynamic_pool_contains_default(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'rr': {
                            'values': [
                                {'value': 'one.unit.tests.'},
                                {'value': 'two.unit.tests.'},
                                {'value': 'default.unit.tests.'},
                                {'value': 'final.unit.tests.'},
                            ]
                        }
                    },
                    'rules': [{'geos': ['AF'], 'pool': 'rr'}],
                },
            },
            lenient=True,
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-pool-rr',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-pool-rr', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='rr--one.unit.tests',
                            type=external,
                            target='one.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--two.unit.tests',
                            type=external,
                            target='two.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--default.unit.tests',
                            type=external,
                            target='default.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--final.unit.tests',
                            type=external,
                            target='final.unit.tests',
                            weight=1,
                        ),
                    ],
                ),
                Profile(
                    name='foo--unit--tests-rule-rr',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-rule-rr', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='rr',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-pool-rr'
                            ),
                            priority=1,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=2,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                ),
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Geographic',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='rr',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-rule-rr'
                            ),
                            geo_mapping=['GEO-AF'],
                        )
                    ],
                ),
            ],
        )

    def test_dynamic_pool_contains_default_no_geo(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'rr': {
                            'values': [
                                {'value': 'one.unit.tests.'},
                                {'value': 'two.unit.tests.'},
                                {'value': 'default.unit.tests.'},
                                {'value': 'final.unit.tests.'},
                            ]
                        }
                    },
                    'rules': [{'pool': 'rr'}],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-pool-rr',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-pool-rr', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='rr--one.unit.tests',
                            type=external,
                            target='one.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--two.unit.tests',
                            type=external,
                            target='two.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--default.unit.tests',
                            type=external,
                            target='default.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--final.unit.tests',
                            type=external,
                            target='final.unit.tests',
                            weight=1,
                        ),
                    ],
                ),
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='rr',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-pool-rr'
                            ),
                            priority=1,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=2,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                ),
            ],
        )

    def test_dynamic_last_pool_contains_default_no_geo(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'cloud': {
                            'values': [{'value': 'cloud.unit.tests.'}],
                            'fallback': 'rr',
                        },
                        'rr': {
                            'values': [
                                {'value': 'one.unit.tests.'},
                                {'value': 'two.unit.tests.'},
                                {'value': 'default.unit.tests.'},
                                {'value': 'final.unit.tests.'},
                            ]
                        },
                    },
                    'rules': [{'pool': 'cloud'}],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-pool-rr',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-pool-rr', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='rr--one.unit.tests',
                            type=external,
                            target='one.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--two.unit.tests',
                            type=external,
                            target='two.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--default.unit.tests',
                            type=external,
                            target='default.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--final.unit.tests',
                            type=external,
                            target='final.unit.tests',
                            weight=1,
                        ),
                    ],
                ),
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='cloud',
                            type=external,
                            target='cloud.unit.tests',
                            priority=1,
                        ),
                        Endpoint(
                            name='rr',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-pool-rr'
                            ),
                            priority=2,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=3,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                ),
            ],
        )

    def test_dynamic_last_pool_equals_default_down(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [
                                {
                                    'value': 'default.unit.tests.',
                                    'status': 'down',
                                }
                            ]
                        }
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-pool-one',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-pool-one', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='one--default.unit.tests',
                            type=external,
                            target='default.unit.tests',
                            weight=1,
                            endpoint_status=EndpointStatus.DISABLED,
                        )
                    ],
                ),
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='one',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-pool-one'
                            ),
                            priority=1,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=2,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                ),
            ],
        )

    def test_dynamic_intermediate_pool_contains_default_no_geo(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'cloud': {
                            'values': [{'value': 'cloud.unit.tests.'}],
                            'fallback': 'rr',
                        },
                        'rr': {
                            'values': [
                                {'value': 'one.unit.tests.'},
                                {'value': 'two.unit.tests.'},
                                {
                                    'value': 'default.unit.tests.',
                                    'status': 'down',
                                },
                                {'value': 'final.unit.tests.'},
                            ],
                            'fallback': 'dc',
                        },
                        'dc': {'values': [{'value': 'dc.unit.tests.'}]},
                    },
                    'rules': [{'pool': 'cloud'}],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-pool-rr',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-pool-rr', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='rr--one.unit.tests',
                            type=external,
                            target='one.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--two.unit.tests',
                            type=external,
                            target='two.unit.tests',
                            weight=1,
                        ),
                        Endpoint(
                            name='rr--default.unit.tests',
                            type=external,
                            target='default.unit.tests',
                            weight=1,
                            endpoint_status=EndpointStatus.DISABLED,
                        ),
                        Endpoint(
                            name='rr--final.unit.tests',
                            type=external,
                            target='final.unit.tests',
                            weight=1,
                        ),
                    ],
                ),
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='cloud',
                            type=external,
                            target='cloud.unit.tests',
                            priority=1,
                        ),
                        Endpoint(
                            name='rr',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-pool-rr'
                            ),
                            priority=2,
                        ),
                        Endpoint(
                            name='dc',
                            type=external,
                            target='dc.unit.tests',
                            priority=3,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=4,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                ),
            ],
        )

    def test_dynamic_intermediate_pool_equals_default_no_geo(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [{'value': 'one.unit.tests.'}],
                            'fallback': 'two',
                        },
                        'two': {
                            'values': [{'value': 'default.unit.tests.'}],
                            'fallback': 'three',
                        },
                        'three': {'values': [{'value': 'three.unit.tests.'}]},
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-pool-two',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-pool-two', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='two--default.unit.tests',
                            type=external,
                            target='default.unit.tests',
                            weight=1,
                        )
                    ],
                ),
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=60
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='one',
                            type=external,
                            target='one.unit.tests',
                            priority=1,
                        ),
                        Endpoint(
                            name='two',
                            type=nested,
                            target_resource_id=name_to_id(
                                'foo--unit--tests-pool-two'
                            ),
                            priority=2,
                        ),
                        Endpoint(
                            name='three',
                            type=external,
                            target='three.unit.tests',
                            priority=3,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='default.unit.tests',
                            priority=4,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                ),
            ],
        )

    def test_dynamic_unique_traffic_managers(self):
        record = self._get_dynamic_record(zone_public)
        data = {
            'type': record._type,
            'ttl': record.ttl,
            'value': record.value,
            'dynamic': record.dynamic._data(),
        }
        record_names = ['www.foo', 'www-foo']
        provider = self._get_provider()

        seen = set()
        for name in record_names:
            record = Record.new(zone_public, name, data=data)
            tms = provider._generate_traffic_managers(record)
            for tm in tms:
                self.assertNotIn(tm.name, seen)
                seen.add(tm.name)

    def test_dynamic_reused_pool(self):
        # test that traffic managers are generated as expected
        provider = self._get_provider()
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'

        record = Record.new(
            zone_public,
            'foo',
            data={
                'octodns': {'lenient': True},
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'sto': {
                            'values': [{'value': 'sto.unit.tests.'}],
                            'fallback': 'iad',
                        },
                        'iad': {
                            'values': [{'value': 'iad.unit.tests.'}],
                            'fallback': 'lhr',
                        },
                        'lhr': {'values': [{'value': 'lhr.unit.tests.'}]},
                    },
                    'rules': [
                        {'geos': ['EU'], 'pool': 'iad'},
                        {'geos': ['EU-GB'], 'pool': 'lhr'},
                        {'geos': ['EU-SE'], 'pool': 'sto'},
                        {'pool': 'lhr'},
                    ],
                },
            },
        )
        profiles = provider._generate_traffic_managers(record)

        self.assertEqual(len(profiles), 4)
        self.assertTrue(
            _profile_is_match(
                profiles[-1],
                Profile(
                    name='foo--unit--tests',
                    traffic_routing_method='Geographic',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests', ttl=record.ttl
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='iad',
                            type=nested,
                            target_resource_id=profiles[0].id,
                            geo_mapping=['GEO-EU'],
                        ),
                        Endpoint(
                            name='lhr',
                            type=nested,
                            target_resource_id=profiles[1].id,
                            geo_mapping=['GB', 'WORLD'],
                        ),
                        Endpoint(
                            name='sto',
                            type=nested,
                            target_resource_id=profiles[2].id,
                            geo_mapping=['SE'],
                        ),
                    ],
                ),
            )
        )

        # test that same record gets populated back from traffic managers
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = profiles
        azrecord = RecordSet(
            ttl=60, target_resource=SubResource(id=profiles[-1].id)
        )
        azrecord.name = record.name or '@'
        azrecord.type = f'Microsoft.Network/dnszones/{record._type}'
        record2 = provider._populate_record(zone_public, azrecord, lenient=True)
        self.assertEqual(record2.dynamic._data(), record.dynamic._data())

        # test that extra changes doesn't show any changes
        desired = Zone(zone_public.name, sub_zones=[])
        desired.add_record(record)
        changes = provider._extra_changes(zone_public, desired, [])
        self.assertEqual(len(changes), 0)

    def test_dynamic_pool_status(self):
        provider = self._get_provider()
        zone1 = Zone('unit.tests.', [])
        record = Record.new(
            zone1,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [
                                {'value': 'one1.unit.tests.', 'status': 'up'}
                            ]
                        },
                        'two': {
                            'values': [
                                {'value': 'two1.unit.tests.', 'status': 'down'},
                                {'value': 'two2.unit.tests.'},
                            ]
                        },
                    },
                    'rules': [{'geos': ['AS'], 'pool': 'one'}, {'pool': 'two'}],
                },
            },
        )

        # statuses are correctly converted to traffic manager profiles and back
        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = provider._profile_name_to_id
        monitor = _get_monitor(record)
        profiles = [
            Profile(
                name='foo--unit--tests-rule-one',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-one', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=external,
                        target='one1.unit.tests',
                        priority=1,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='default.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-pool-two',
                traffic_routing_method='Weighted',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-pool-two', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='two--two1.unit.tests',
                        type=external,
                        target='two1.unit.tests',
                        weight=1,
                        endpoint_status=EndpointStatus.DISABLED,
                    ),
                    Endpoint(
                        name='two--two2.unit.tests',
                        type=external,
                        target='two2.unit.tests',
                        weight=1,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-rule-two',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-two', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='two',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-pool-two'
                        ),
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='default.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests',
                traffic_routing_method='Geographic',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-one'
                        ),
                        geo_mapping=['GEO-AS', 'GEO-ME'],
                    ),
                    Endpoint(
                        name='two',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-two'
                        ),
                        geo_mapping=['WORLD'],
                    ),
                ],
            ),
        ]
        self._validate_dynamic(record, profiles)

        # _process_desired_zone shouldn't change anything when status value is
        # supported
        zone1 = Zone(zone_public.name, sub_zones=[])
        record.dynamic.pools['one'].data['values'][0]['status'] = 'down'
        zone1.add_record(record)
        zone2 = provider._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertTrue(record.data, record2.data)

    def test_protocol_process_desired_zone(self):
        zone1 = Zone(zone_public.name, sub_zones=[])
        record1 = Record.new(
            zone1,
            'foo',
            data={
                'octodns': {'healthcheck': {'protocol': 'ICMP'}},
                'type': 'A',
                'ttl': 42,
                'value': '1.2.3.4',
            },
            lenient=True,
        )
        zone1.add_record(record1)
        with self.assertRaises(SupportsException) as ctx:
            self._get_provider()._process_desired_zone(zone1.copy())
        self.assertEqual(
            'mock_id: healthcheck protocol "ICMP" not supported',
            str(ctx.exception),
        )

    def test_simple_process_desired_zone(self):
        # simple records should not get changed by _process_desired_zone
        zone1 = Zone(zone_public.name, sub_zones=[])
        record1 = Record.new(
            zone1,
            'foo',
            data={'type': 'CNAME', 'ttl': 86400, 'value': 'one.unit.tests.'},
        )
        zone1.add_record(record1)
        zone2 = self._get_provider()._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertTrue(record1.data, record2.data)

    def test_dynamic_A(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'A',
                'ttl': 60,
                'values': ['9.9.9.9'],
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [
                                {'value': '11.11.11.11'},
                                {'value': '12.12.12.12'},
                            ],
                            'fallback': 'two',
                        },
                        'two': {'values': [{'value': '2.2.2.2'}]},
                    },
                    'rules': [{'geos': ['AF'], 'pool': 'one'}, {'pool': 'two'}],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        profiles = [
            Profile(
                name='foo--unit--tests-A-pool-one',
                traffic_routing_method='Weighted',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-a-pool-one', ttl=record.ttl
                ),
                monitor_config=_get_monitor(record),
                endpoints=[
                    Endpoint(
                        name='one--11.11.11.11',
                        type=external,
                        target='11.11.11.11',
                        weight=1,
                    ),
                    Endpoint(
                        name='one--12.12.12.12',
                        type=external,
                        target='12.12.12.12',
                        weight=1,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-A-rule-one',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-a-rule-one', ttl=record.ttl
                ),
                monitor_config=_get_monitor(record),
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-A-pool-one'
                        ),
                        priority=1,
                    ),
                    Endpoint(
                        name='two', type=external, target='2.2.2.2', priority=2
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='9.9.9.9',
                        priority=3,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-A-rule-two',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-a-rule-two', ttl=record.ttl
                ),
                monitor_config=_get_monitor(record),
                endpoints=[
                    Endpoint(
                        name='two', type=external, target='2.2.2.2', priority=1
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='9.9.9.9',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-A',
                traffic_routing_method='Geographic',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-a', ttl=record.ttl
                ),
                monitor_config=_get_monitor(record),
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-A-rule-one'
                        ),
                        geo_mapping=['GEO-AF'],
                    ),
                    Endpoint(
                        name='two',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-A-rule-two'
                        ),
                        geo_mapping=['WORLD'],
                    ),
                ],
            ),
        ]
        self._validate_dynamic(record, profiles)

        provider = self._get_provider()

        # test that the record and ATM profile gets created
        tm_sync = provider._tm_client.profiles.create_or_update
        create = provider.dns_client.record_sets.create_or_update
        provider._apply_Create(Create(record))
        # sync is called once for each profile, plus 1 at the end for nested
        # endpoints to workaround A/AAAA nesting limitation in Azure
        self.assertEqual(tm_sync.call_count, len(profiles) + 1)
        create.assert_called_once()

        # test broken alias
        azrecord = RecordSet(ttl=60, target_resource=SubResource(id=None))
        azrecord.name = record.name or '@'
        azrecord.type = f'Microsoft.Network/dnszones/{record._type}'
        record2 = provider._populate_record(zone_public, azrecord, lenient=True)
        self.assertEqual(record2.values, [])

    def test_dynamic_AAAA(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'AAAA',
                'ttl': 60,
                'values': ['f::f'],
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [{'value': '1::1'}, {'value': '2::2'}]
                        }
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        monitor = _get_monitor(record)
        profiles = [
            Profile(
                name='foo--unit--tests-AAAA-pool-one',
                traffic_routing_method='Weighted',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-aaaa-pool-one',
                    ttl=record.ttl,
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one--1--1', type=external, target='1::1', weight=1
                    ),
                    Endpoint(
                        name='one--2--2', type=external, target='2::2', weight=1
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-AAAA',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-aaaa', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-AAAA-pool-one'
                        ),
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='f::f',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
        ]
        self._validate_dynamic(record, profiles)

        provider = self._get_provider()

        # test that the record and ATM profile gets created
        tm_sync = provider._tm_client.profiles.create_or_update
        create = provider.dns_client.record_sets.create_or_update
        provider._apply_Create(Create(record))
        # sync is called once for each profile, plus 1 at the end for nested
        # endpoints to workaround A/AAAA nesting limitation in Azure
        self.assertEqual(tm_sync.call_count, len(profiles) + 1)
        create.assert_called_once()

        # test broken alias
        azrecord = RecordSet(ttl=60, target_resource=SubResource(id=None))
        azrecord.name = record.name or '@'
        azrecord.type = f'Microsoft.Network/dnszones/{record._type}'
        record2 = provider._populate_record(zone_public, azrecord, lenient=True)
        self.assertEqual(record2.values, [])

    def test_always_serve_disabled(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'AAAA',
                'ttl': 60,
                'values': ['f::f'],
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1::1', 'status': 'down'}]}
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-AAAA',
                    traffic_routing_method='Priority',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-aaaa', ttl=record.ttl
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='one',
                            type=external,
                            target='1::1',
                            priority=1,
                            endpoint_status=EndpointStatus.DISABLED,
                            always_serve=AlwaysServe.DISABLED,
                        ),
                        Endpoint(
                            name='--default--',
                            type=external,
                            target='f::f',
                            priority=2,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                )
            ],
        )

    def test_always_serve_enabled(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'AAAA',
                'ttl': 60,
                'values': ['1::1'],
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1::1', 'status': 'up'}]}
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        self._validate_dynamic(
            record,
            [
                Profile(
                    name='foo--unit--tests-AAAA',
                    traffic_routing_method='Geographic',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-aaaa', ttl=record.ttl
                    ),
                    monitor_config=_get_monitor(record),
                    endpoints=[
                        Endpoint(
                            name='one--default--',
                            type=external,
                            target='1::1',
                            weight=1,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                            geo_mapping=['WORLD'],
                        )
                    ],
                )
            ],
        )

    def test_dynamic_subnets_and_geos_combined(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'def.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': 'one.unit.tests.'}]},
                        'def': {
                            'values': [
                                {'value': 'def.unit.tests.', 'status': 'up'}
                            ]
                        },
                    },
                    'rules': [
                        {
                            'subnets': ['10.1.0.0/16'],
                            'geos': ['AF'],
                            'pool': 'one',
                        },
                        {'pool': 'def'},
                    ],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        monitor = _get_monitor(record)
        profiles = [
            Profile(
                name='foo--unit--tests-rule-one',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-one', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=external,
                        target='one.unit.tests',
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='def.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-geo',
                traffic_routing_method='Geographic',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-geo', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-one'
                        ),
                        geo_mapping=['GEO-AF'],
                    ),
                    Endpoint(
                        name='def--default--',
                        type=external,
                        target='def.unit.tests',
                        geo_mapping=['WORLD'],
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests',
                traffic_routing_method='Subnet',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-one'
                        ),
                        subnets=_format_azure_subnets(['10.1.0.0/16']),
                    ),
                    Endpoint(
                        name='--geo--',
                        type=nested,
                        target_resource_id=name_to_id('foo--unit--tests-geo'),
                    ),
                ],
            ),
        ]
        self._validate_dynamic(record, profiles)

    def test_dynamic_subnets_and_geos_separate(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'def.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': 'one.unit.tests.'}]},
                        'two': {'values': [{'value': 'two.unit.tests.'}]},
                        'def': {
                            'values': [
                                {'value': 'def.unit.tests.', 'status': 'up'}
                            ]
                        },
                    },
                    'rules': [
                        {'subnets': ['10.1.0.0/16'], 'pool': 'one'},
                        {'geos': ['AF'], 'pool': 'two'},
                        {'pool': 'def'},
                    ],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        monitor = _get_monitor(record)
        profiles = [
            Profile(
                name='foo--unit--tests-rule-one',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-one', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=external,
                        target='one.unit.tests',
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='def.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-rule-two',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-two', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='two',
                        type=external,
                        target='two.unit.tests',
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='def.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-geo',
                traffic_routing_method='Geographic',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-geo', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='two',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-two'
                        ),
                        geo_mapping=['GEO-AF'],
                    ),
                    Endpoint(
                        name='def--default--',
                        type=external,
                        target='def.unit.tests',
                        geo_mapping=['WORLD'],
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests',
                traffic_routing_method='Subnet',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-one'
                        ),
                        subnets=_format_azure_subnets(['10.1.0.0/16']),
                    ),
                    Endpoint(
                        name='--geo--',
                        type=nested,
                        target_resource_id=name_to_id('foo--unit--tests-geo'),
                    ),
                ],
            ),
        ]
        self._validate_dynamic(record, profiles)

    def test_dynamic_all_profiles(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'def.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': 'one.unit.tests.'}]},
                        'two': {'values': [{'value': 'two.unit.tests.'}]},
                        'glb': {
                            'values': [
                                {'value': 'glb1.unit.tests.'},
                                {'value': 'glb2.unit.tests.'},
                            ]
                        },
                    },
                    'rules': [
                        {
                            'subnets': ['10.1.0.0/16'],
                            'geos': ['EU'],
                            'pool': 'one',
                        },
                        {'geos': ['AF'], 'pool': 'two'},
                        {'pool': 'glb'},
                    ],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        monitor = _get_monitor(record)
        profiles = [
            Profile(
                name='foo--unit--tests-rule-one',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-one', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=external,
                        target='one.unit.tests',
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='def.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-rule-two',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-two', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='two',
                        type=external,
                        target='two.unit.tests',
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='def.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-pool-glb',
                traffic_routing_method='Weighted',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-pool-glb', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='glb--glb1.unit.tests',
                        type=external,
                        target='glb1.unit.tests',
                        weight=1,
                    ),
                    Endpoint(
                        name='glb--glb2.unit.tests',
                        type=external,
                        target='glb2.unit.tests',
                        weight=1,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-rule-glb',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-glb', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='glb',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-pool-glb'
                        ),
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='def.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests-geo',
                traffic_routing_method='Geographic',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-geo', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-one'
                        ),
                        geo_mapping=['GEO-EU'],
                    ),
                    Endpoint(
                        name='two',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-two'
                        ),
                        geo_mapping=['GEO-AF'],
                    ),
                    Endpoint(
                        name='glb',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-glb'
                        ),
                        geo_mapping=['WORLD'],
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests',
                traffic_routing_method='Subnet',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-one'
                        ),
                        subnets=_format_azure_subnets(['10.1.0.0/16']),
                    ),
                    Endpoint(
                        name='--geo--',
                        type=nested,
                        target_resource_id=name_to_id('foo--unit--tests-geo'),
                    ),
                ],
            ),
        ]
        self._validate_dynamic(record, profiles)

    def test_dynamic_subnets_only(self):
        record = Record.new(
            zone_public,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'def.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': 'one.unit.tests.'}]},
                        'def': {
                            'values': [
                                {'value': 'def.unit.tests.', 'status': 'up'}
                            ]
                        },
                    },
                    'rules': [
                        {'subnets': ['10.1.0.0/16'], 'pool': 'one'},
                        {'pool': 'def'},
                    ],
                },
            },
        )

        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        nested = 'Microsoft.Network/trafficManagerProfiles/nestedEndpoints'
        name_to_id = self._get_provider()._profile_name_to_id
        monitor = _get_monitor(record)
        profiles = [
            Profile(
                name='foo--unit--tests-rule-one',
                traffic_routing_method='Priority',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests-rule-one', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=external,
                        target='one.unit.tests',
                        priority=1,
                    ),
                    Endpoint(
                        name='--default--',
                        type=external,
                        target='def.unit.tests',
                        priority=2,
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
            Profile(
                name='foo--unit--tests',
                traffic_routing_method='Subnet',
                dns_config=DnsConfig(
                    relative_name='foo--unit--tests', ttl=record.ttl
                ),
                monitor_config=monitor,
                endpoints=[
                    Endpoint(
                        name='one',
                        type=nested,
                        target_resource_id=name_to_id(
                            'foo--unit--tests-rule-one'
                        ),
                        subnets=_format_azure_subnets(['10.1.0.0/16']),
                    ),
                    Endpoint(
                        name='def--default--',
                        type=external,
                        target='def.unit.tests',
                        endpoint_status=EndpointStatus.ENABLED,
                        always_serve=AlwaysServe.ENABLED,
                    ),
                ],
            ),
        ]
        self._validate_dynamic(record, profiles)

    def test_sync_traffic_managers(self):
        provider, zone, record = self._get_dynamic_package()
        provider._populate_traffic_managers()

        tm_sync = provider._tm_client.profiles.create_or_update

        prefix = 'foo--unit--tests'
        expected_seen = {
            prefix,
            f'{prefix}-pool-two',
            f'{prefix}-rule-one',
            f'{prefix}-rule-two',
        }

        # test no change
        profiles = provider._generate_traffic_managers(record)
        seen = provider._sync_traffic_managers(profiles)
        self.assertEqual(seen, expected_seen)
        tm_sync.assert_not_called()

        # test that changing weight causes update API call
        dynamic = record.dynamic._data()
        dynamic['pools']['two']['values'][0]['weight'] = 14
        data = {
            'type': 'CNAME',
            'ttl': record.ttl,
            'value': record.value,
            'dynamic': dynamic,
            'octodns': record.octodns,
        }
        new_record = Record.new(zone, record.name, data)
        tm_sync.reset_mock()
        profiles = provider._generate_traffic_managers(new_record)
        seen2 = provider._sync_traffic_managers(profiles)
        self.assertEqual(seen2, expected_seen)
        tm_sync.assert_called_once()

        # test that new profile was successfully inserted in cache
        new_profile = provider._get_tm_profile_by_name(f'{prefix}-pool-two')
        self.assertEqual(new_profile.endpoints[0].weight, 14)

    def test_sync_traffic_managers_duplicate(self):
        provider, zone, record = self._get_dynamic_package()
        tm_sync = provider._tm_client.profiles.create_or_update

        # change and duplicate profiles
        profile = self._get_tm_profiles(provider)[0]
        profile.name = 'changing_this_to_trigger_sync'
        provider._sync_traffic_managers([profile, profile])

        # it should only be called once for duplicate profiles
        tm_sync.assert_called_once()

    def test_find_traffic_managers(self):
        provider, zone, record = self._get_dynamic_package()

        # insert a non-matching profile
        sample_profile = self._get_tm_profiles(provider)[0]
        # dummy record for generating suffix
        record2 = Record.new(
            zone,
            record.name + '2',
            data={
                'type': record._type,
                'ttl': record.ttl,
                'value': record.value,
            },
        )
        prefix2 = _root_traffic_manager_name(record2)
        tm_id = provider._profile_name_to_id
        extra_profile = Profile(
            id=tm_id(f'{prefix2}-pool-random'),
            name=f'{prefix2}-pool-random',
            traffic_routing_method='Weighted',
            dns_config=sample_profile.dns_config,
            monitor_config=sample_profile.monitor_config,
            endpoints=sample_profile.endpoints,
        )
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value.append(extra_profile)
        provider._populate_traffic_managers()

        # implicitly asserts that non-matching profile is not included
        prefix = _root_traffic_manager_name(record)
        self.assertEqual(
            provider._find_traffic_managers(record),
            {
                prefix,
                f'{prefix}-pool-two',
                f'{prefix}-rule-one',
                f'{prefix}-rule-two',
            },
        )

    def test_traffic_manager_gc(self):
        provider, zone, record = self._get_dynamic_package()
        provider._populate_traffic_managers()

        profiles = provider._find_traffic_managers(record)
        profile_delete_mock = provider._tm_client.profiles.delete

        provider._traffic_managers_gc(record, profiles)
        profile_delete_mock.assert_not_called()

        profile_delete_mock.reset_mock()
        remove = list(profiles)[3]
        profiles.discard(remove)

        provider._traffic_managers_gc(record, profiles)
        profile_delete_mock.assert_has_calls(
            [call(provider._resource_group, remove)]
        )

    def test_apply(self):
        provider = self._get_provider()

        expected_n = len(octo_records)
        half = int(expected_n / 2)
        changes = [Create(r) for r in octo_records[:half]] + [
            Update(r, r) for r in octo_records[half:]
        ]
        deletes = [Delete(r) for r in octo_records]

        self.assertEqual(
            expected_n, provider.apply(Plan(None, zone_public, changes, True))
        )
        self.assertEqual(
            expected_n,
            provider.apply(Plan(zone_public, zone_public, deletes, True)),
        )

    def test_apply_create_dynamic(self):
        provider = self._get_provider()

        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = []

        tm_sync = provider._tm_client.profiles.create_or_update

        record = self._get_dynamic_record(zone_public)

        profiles = self._get_tm_profiles(provider)

        provider._apply_Create(Create(record))
        # create was called as many times as number of profiles required for
        # the dynamic record
        self.assertEqual(tm_sync.call_count, len(profiles))

        create = provider.dns_client.record_sets.create_or_update
        create.assert_called_once()

    def test_apply_create_root_ns_management(self):
        provider = self._get_provider()

        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = []

        provider._required_root_ns_values['unit.tests'] = set(
            ('ns1-1.azure-dns.com.', 'ns1-1.azure-dns.info.')
        )

        # modification required
        record = Record.new(
            zone_public,
            '',
            data={
                'ttl': 3600,
                'type': 'NS',
                'values': ('ns1.unit.tests.', 'ns2.unit.tests.'),
            },
        )

        provider._apply_Create(Create(record))

        create = provider.dns_client.record_sets.create_or_update
        create.assert_called_once_with(
            resource_group_name='mock_rg',
            zone_name='unit.tests',
            relative_record_set_name='@',
            record_type='NS',
            parameters={
                'ns_records': [
                    NsRecord(nsdname='ns1-1.azure-dns.com.'),
                    NsRecord(nsdname='ns1-1.azure-dns.info.'),
                    NsRecord(nsdname='ns1.unit.tests.'),
                    NsRecord(nsdname='ns2.unit.tests.'),
                ],
                'ttl': 3600,
            },
        )

    def test_apply_update_dynamic(self):
        # existing is simple, new is dynamic
        provider = self._get_provider()
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value = []
        profiles = self._get_tm_profiles(provider)
        dynamic_record = self._get_dynamic_record(zone_public)
        simple_record = Record.new(
            zone_public,
            dynamic_record.name,
            data={'type': 'CNAME', 'ttl': 3600, 'value': 'cname.unit.tests.'},
        )
        change = Update(simple_record, dynamic_record)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        self.assertEqual(tm_sync.call_count, len(profiles))
        dns_update.assert_called_once()
        tm_delete.assert_not_called()

        # existing is dynamic, new is simple
        provider, existing, dynamic_record = self._get_dynamic_package()
        profiles = self._get_tm_profiles(provider)
        change = Update(dynamic_record, simple_record)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        tm_sync.assert_not_called()
        dns_update.assert_called_once()
        self.assertEqual(tm_delete.call_count, len(profiles))

        # both are dynamic, healthcheck port is changed
        provider, existing, dynamic_record = self._get_dynamic_package()
        profiles = self._get_tm_profiles(provider)
        dynamic_record2 = self._get_dynamic_record(existing)
        dynamic_record2.octodns['healthcheck']['port'] += 1
        change = Update(dynamic_record, dynamic_record2)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        self.assertEqual(tm_sync.call_count, len(profiles))
        dns_update.assert_not_called()
        tm_delete.assert_not_called()

        # both are dynamic, extra profile should be deleted
        provider, existing, dynamic_record = self._get_dynamic_package()
        sample_profile = self._get_tm_profiles(provider)[0]
        tm_id = provider._profile_name_to_id
        root_profile_name = _root_traffic_manager_name(dynamic_record)
        extra_profile = Profile(
            id=tm_id(f'{root_profile_name}-pool-random'),
            name=f'{root_profile_name}-pool-random',
            traffic_routing_method='Weighted',
            dns_config=sample_profile.dns_config,
            monitor_config=sample_profile.monitor_config,
            endpoints=sample_profile.endpoints,
        )
        tm_list = provider._tm_client.profiles.list_by_resource_group
        tm_list.return_value.append(extra_profile)
        change = Update(dynamic_record, dynamic_record)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        tm_sync.assert_not_called()
        dns_update.assert_not_called()
        tm_delete.assert_called_once()

        # both are dynamic but alias is broken
        provider, existing, record1 = self._get_dynamic_package()
        azrecord = RecordSet(
            ttl=record1.ttl, target_resource=SubResource(id=None)
        )
        azrecord.name = record1.name or '@'
        azrecord.type = f'Microsoft.Network/dnszones/{record1._type}'

        record2 = provider._populate_record(zone_public, azrecord, lenient=True)
        self.assertIsNone(record2.value)

        change = Update(record2, record1)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        tm_sync.assert_not_called()
        dns_update.assert_called_once()
        tm_delete.assert_not_called()

    def test_apply_update_dynamic_A(self):
        # existing is simple, new is dynamic
        provider = self._get_provider()
        simple_record = Record.new(
            zone_public,
            'foo',
            data={'type': 'A', 'ttl': 3600, 'values': ['1.1.1.1', '2.2.2.2']},
        )
        dynamic_record = Record.new(
            zone_public,
            simple_record.name,
            data={
                'type': 'A',
                'ttl': 60,
                'values': ['1.1.1.1'],
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [
                                {'value': '8.8.8.8'},
                                {'value': '4.4.4.4'},
                            ],
                            'fallback': 'two',
                        },
                        'two': {'values': [{'value': '9.9.9.9'}]},
                    },
                    'rules': [{'geos': ['AF'], 'pool': 'two'}, {'pool': 'one'}],
                },
            },
        )
        num_tms = len(provider._generate_traffic_managers(dynamic_record))
        change = Update(simple_record, dynamic_record)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        # sync is called once for each profile, plus 1 at the end for nested
        # endpoints to workaround A/AAAA nesting limitation in Azure
        self.assertEqual(tm_sync.call_count, num_tms + 1)
        dns_update.assert_called_once()
        tm_delete.assert_not_called()

        # both are dynamic, healthcheck port is changed to trigger sync on
        # all profiles
        provider = self._get_provider()
        dynamic_record2 = Record.new(
            zone_public,
            dynamic_record.name,
            data={
                'type': dynamic_record._type,
                'ttl': 300,
                'values': dynamic_record.values,
                'dynamic': dynamic_record.dynamic._data(),
                'octodns': {'healthcheck': {'port': 4433}},
            },
        )
        change = Update(dynamic_record, dynamic_record2)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        # sync is called once for each profile, extra call at the end is not
        # needed when existing dynamic record is already aliased to its root
        # profile
        self.assertEqual(tm_sync.call_count, num_tms)
        dns_update.assert_not_called()
        tm_delete.assert_not_called()

    def test_apply_update_dynamic_A_singluar(self):
        # existing is simple, new is dynamic that needs only one profile
        provider = self._get_provider()
        simple_record = Record.new(
            zone_public,
            'foo',
            data={'type': 'A', 'ttl': 3600, 'values': ['1.1.1.1', '2.2.2.2']},
        )
        dynamic_record = Record.new(
            zone_public,
            simple_record.name,
            data={
                'type': 'A',
                'ttl': 60,
                'values': ['1.1.1.1'],
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [
                                {'value': '8.8.8.8'},
                                {'value': '1.1.1.1', 'status': 'up'},
                            ]
                        }
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        external = 'Microsoft.Network/trafficManagerProfiles/externalEndpoints'
        self._validate_dynamic(
            dynamic_record,
            [
                Profile(
                    name='foo--unit--tests-A',
                    traffic_routing_method='Weighted',
                    dns_config=DnsConfig(
                        relative_name='foo--unit--tests-a',
                        ttl=dynamic_record.ttl,
                    ),
                    monitor_config=_get_monitor(dynamic_record),
                    endpoints=[
                        Endpoint(
                            name='one--8.8.8.8',
                            type=external,
                            target='8.8.8.8',
                            weight=1,
                        ),
                        Endpoint(
                            name='one--1.1.1.1--default--',
                            type=external,
                            target='1.1.1.1',
                            weight=1,
                            endpoint_status=EndpointStatus.ENABLED,
                            always_serve=AlwaysServe.ENABLED,
                        ),
                    ],
                )
            ],
        )

        change = Update(simple_record, dynamic_record)
        provider._apply_Update(change)
        tm_sync, dns_update, tm_delete = (
            provider._tm_client.profiles.create_or_update,
            provider.dns_client.record_sets.create_or_update,
            provider._tm_client.profiles.delete,
        )
        self.assertEqual(tm_sync.call_count, 1)
        dns_update.assert_called_once()
        tm_delete.assert_not_called()

    def test_apply_delete_dynamic(self):
        provider, existing, record = self._get_dynamic_package()
        provider._populate_traffic_managers()
        profiles = self._get_tm_profiles(provider)
        change = Delete(record)
        provider._apply_Delete(change)
        dns_delete, tm_delete = (
            provider.dns_client.record_sets.delete,
            provider._tm_client.profiles.delete,
        )
        dns_delete.assert_called_once()
        self.assertEqual(tm_delete.call_count, len(profiles))

    def test_create_zone(self):
        provider = self._get_provider()

        changes = []
        for i in octo_records:
            changes.append(Create(i))
        desired = Zone('unit2.test.', [])

        err_msg = 'The Resource \'Microsoft.Network/dnszones/unit2.test\' '
        err_msg += 'under resource group \'mock_rg\' was not found.'
        _get = provider.dns_client.zones.get
        _get.side_effect = CloudError(Mock(status=404), err_msg)

        expected_n = len(octo_records)
        self.assertEqual(
            expected_n, provider.apply(Plan(None, desired, changes, True))
        )

    def test_check_zone_no_create(self):
        provider = self._get_provider()

        rs = []
        recordSet = RecordSet(a_records=[ARecord(ipv4_address='1.1.1.1')])
        recordSet.name, recordSet.ttl, recordSet.type = 'a1', 0, 'A'
        rs.append(recordSet)
        recordSet = RecordSet(
            a_records=[
                ARecord(ipv4_address='1.1.1.1'),
                ARecord(ipv4_address='2.2.2.2'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'a2', 1, 'A'
        rs.append(recordSet)

        record_list = provider.dns_client.record_sets.list_by_dns_zone
        record_list.return_value = _DeferredResourceNotFoundPager()

        zone = Zone('unit3.test.', [])
        exists = provider.populate(zone)
        self.assertFalse(exists)

        self.assertEqual(len(zone.records), 0)

    def test_populate_caches_root_ns(self):
        provider = self._get_provider()

        # zone already exists
        provider._azure_zones.add('unit.test')

        rs = []

        recordSet = RecordSet(
            ns_records=[
                NsRecord(nsdname='ns1.unit.test.'),
                NsRecord(nsdname='ns1-1.azure-dns.com.'),
                NsRecord(nsdname='ns1-1.azure-dns.info.'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = '@', 9, 'NS'
        rs.append(recordSet)

        recordSet = RecordSet(ns_records=[NsRecord(nsdname='ns3.unit.test.')])
        recordSet.name, recordSet.ttl, recordSet.type = 'sub', 12, 'NS'
        rs.append(recordSet)

        record_list = provider.dns_client.record_sets.list_by_dns_zone
        record_list.return_value = rs

        # zone will exist and have a mixture of NS records
        zone = Zone('unit.test.', [])
        self.assertTrue(provider.populate(zone))
        self.assertEqual(
            {
                'unit.test': set(
                    ('ns1-1.azure-dns.com.', 'ns1-1.azure-dns.info.')
                )
            },
            provider._required_root_ns_values,
        )

    def test_populate_skips_unsupported_alias(self):
        provider = self._get_provider()

        # zone already exists
        provider._azure_zones.add('unit.test')

        front_door_id = (
            '/subscriptions/123456/resourceGroups/rg/providers/'
            'Microsoft.Cdn/profiles/prdglobal-redirect/afdEndpoints/'
            'wwwexamplecom'
        )

        rs = []

        # root A record aliased to a Front Door endpoint, not a Traffic
        # Manager profile; octoDNS doesn't know how to manage this
        recordSet = RecordSet(
            ttl=300, target_resource=SubResource(id=front_door_id)
        )
        recordSet.name, recordSet.type = '@', 'A'
        recordSet.fqdn = 'unit.test.'
        rs.append(recordSet)

        # a normal record that should still be populated
        recordSet = RecordSet(a_records=[ARecord(ipv4_address='1.2.3.4')])
        recordSet.name, recordSet.ttl, recordSet.type = 'www', 300, 'A'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)

        record_list = provider.dns_client.record_sets.list_by_dns_zone
        record_list.return_value = rs

        zone = Zone('unit.test.', [])
        with self.assertLogs(provider.log.name, level='WARNING') as ctx:
            self.assertTrue(provider.populate(zone))

        # only the normal record was added, the alias was skipped
        self.assertEqual(1, len(zone.records))
        self.assertEqual('www', list(zone.records)[0].name)

        # the skipped alias was remembered
        self.assertEqual(
            {('', 'A'): front_door_id},
            provider._unsupported_aliases['unit.test'],
        )

        # and a warning was logged about it
        self.assertTrue(
            any(
                'is an Azure alias to' in m and front_door_id in m
                for m in ctx.output
            )
        )

    def test_populate_clears_stale_unsupported_aliases(self):
        provider = self._get_provider()
        provider._azure_zones.add('unit.test')

        # seed a stale entry from a previous populate
        provider._unsupported_aliases['unit.test'][('', 'A')] = 'stale-id'

        record_list = provider.dns_client.record_sets.list_by_dns_zone
        record_list.return_value = []

        zone = Zone('unit.test.', [])
        provider.populate(zone)

        # re-populating with no matching alias clears the stale entry
        self.assertEqual({}, provider._unsupported_aliases['unit.test'])

    def test_process_desired_zone_unsupported_alias(self):
        provider = self._get_provider()

        front_door_id = (
            '/subscriptions/123456/resourceGroups/rg/providers/'
            'Microsoft.Cdn/profiles/prdglobal-redirect/afdEndpoints/'
            'wwwexamplecom'
        )
        provider._unsupported_aliases[zone_public.name[:-1]][
            ('', 'A')
        ] = front_door_id

        # desired config doesn't collide with the skipped alias, no error
        desired = Zone(zone_public.name, sub_zones=[])
        desired.add_record(
            Record.new(
                desired, 'www', {'ttl': 300, 'type': 'A', 'values': ['1.2.3.4']}
            )
        )
        ret = provider._process_desired_zone(desired)
        self.assertEqual(1, len(list(ret.records)))

        # desired config tries to (re)create the same name/type as the
        # skipped alias, that's an error
        desired = Zone(zone_public.name, sub_zones=[])
        desired.add_record(
            Record.new(
                desired, '', {'ttl': 300, 'type': 'A', 'values': ['1.2.3.4']}
            )
        )
        with self.assertRaises(AzureException) as ctx:
            provider._process_desired_zone(desired)
        msg = str(ctx.exception)
        self.assertIn('is an Azure alias to', msg)
        self.assertIn(front_door_id, msg)
        self.assertIn(
            'delete the alias in Azure or remove the record from the config',
            msg,
        )

    def test_data_for_dynamic_missing_profile(self):
        provider = self._get_provider()

        # a Traffic Manager profile id that doesn't exist in this resource
        # group (wrong RG, no permission, deleted, ...)
        tm_id = provider._profile_name_to_id('missing')
        azrecord = RecordSet(ttl=60, target_resource=SubResource(id=tm_id))
        azrecord.name = '@'
        azrecord.type = 'Microsoft.Network/dnszones/A'
        azrecord.fqdn = 'unit.tests.'

        with self.assertRaises(AzureException) as ctx:
            provider._data_for_dynamic(azrecord)
        msg = str(ctx.exception)
        self.assertIn(tm_id, msg)
        self.assertIn('unit.tests.', msg)
        self.assertIn('not found in resource group', msg)
        self.assertIn(provider._resource_group, msg)

    def test_check_zone_create_caches_root_ns(self):
        provider = self._get_provider()

        # w/o create we just don't find the zone
        self.assertFalse(provider._check_zone('some.zone.com'))

        test_zone = AzureZone(location='global')
        test_zone.name_servers = [
            'ns1-1.azure-dns.com.',
            'ns1-1.azure-dns.info.',
        ]
        provider.dns_client.zones.create_or_update.return_value = test_zone

        # with create we'll fail to find it, create it, and grab it's root NS
        # record values
        self.assertTrue(provider._check_zone('unit.test', create=True))
        self.assertEqual(
            {
                'unit.test': set(
                    ('ns1-1.azure-dns.com.', 'ns1-1.azure-dns.info.')
                )
            },
            provider._required_root_ns_values,
        )

    def test_ensure_required_root_ns_values(self):
        provider = self._get_provider()

        # stuff some required values into the cache
        required = set(('ns1-1.azure-dns.com.', 'ns1-1.azure-dns.info.'))
        provider._required_root_ns_values = {'unit.test': required}

        zone = Zone('unit.test.', [])

        custom = set(('ns1.unit.test.', 'ns2.unit.test.'))

        # no required values
        record = Record.new(
            zone, '', data={'ttl': 4, 'type': 'NS', 'values': list(custom)}
        )
        ret, modified = provider._ensure_required_root_ns_values(record)
        self.assertTrue(modified)
        self.assertEqual(required | custom, set(ret.values))
        # make sure original record wasn't modified
        self.assertEqual(2, len(record.values))
        # same behavior with _process_desired_zone
        zone.add_record(record, replace=True)
        ret = provider._process_desired_zone(zone)
        ret = list(ret.records)[0]
        self.assertEqual(required | custom, set(ret.values))

        # has partial required
        record = Record.new(
            zone,
            '',
            data={
                'ttl': 4,
                'type': 'NS',
                'values': list(custom) + list(required)[1:],
            },
        )
        ret, modified = provider._ensure_required_root_ns_values(record)
        self.assertTrue(modified)
        self.assertEqual(required | custom, set(ret.values))
        self.assertEqual(3, len(record.values))
        # same behavior with _process_desired_zone
        zone.add_record(record, replace=True)
        ret = provider._process_desired_zone(zone)
        ret = list(ret.records)[0]
        self.assertEqual(required | custom, set(ret.values))

        # has everything that's required
        record = Record.new(
            zone,
            '',
            data={
                'ttl': 4,
                'type': 'NS',
                'values': list(custom) + list(required),
            },
        )
        ret, modified = provider._ensure_required_root_ns_values(record)
        # was not modified b/c it's already complete
        self.assertFalse(modified)
        # same behavior with _process_desired_zone
        zone.add_record(record, replace=True)
        ret = provider._process_desired_zone(zone)
        # same object, no copy
        self.assertEqual(id(zone), id(ret))

        # has just the required
        record = Record.new(
            zone, '', data={'ttl': 4, 'type': 'NS', 'values': list(required)}
        )
        ret, modified = provider._ensure_required_root_ns_values(record)
        # was not modified b/c it's already complete
        self.assertFalse(modified)
        # same behavior with _process_desired_zone
        zone.add_record(record, replace=True)
        ret = provider._process_desired_zone(zone)
        # same object, no copy
        self.assertEqual(id(zone), id(ret))

    def test_cli_provider(self):
        '''Tests that the AzureProvider is created correctly'''
        provider = AzureProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            client_credential_method='cli',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            strict_supports=False,
        )

        self.assertIsInstance(provider._client_credential, AzureCliCredential)

    def test_no_provider(self):
        provider = AzureProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            client_credential_method='foobar',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            strict_supports=False,
        )
        with self.assertRaises(AzureException):
            _ = provider._client_credential

    def test_client_retry_policy(self):
        # client_status_retries & client_total_retries
        provider = self._get_provider()
        policy = provider._dns_client_retry_policy
        # get provider passes client_status_retries=4 and client_total_retries=42
        self.assertEqual(4, policy.status_retries)
        self.assertEqual(42, policy.total_retries)
        # we should have defaults for these
        self.assertEqual(0.8, policy.backoff_factor)
        self.assertEqual(120, policy.backoff_max)

        # client_retry_policy
        provider = AzureProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            strict_supports=False,
            client_retry_policy={'backoff_factor': 0.5, 'backoff_max': 90},
        )
        policy = provider._dns_client_retry_policy
        # we should have the (azure) defaults we passed client_retry_policy and
        # didn't include them
        self.assertEqual(3, policy.status_retries)
        self.assertEqual(10, policy.total_retries)
        # and we should have the values we explicitly set
        self.assertEqual(0.5, policy.backoff_factor)
        self.assertEqual(90, policy.backoff_max)

    @patch('octodns_azure.TrafficManagerManagementClient')
    @patch('octodns_azure.DnsManagementClient')
    @patch('octodns_azure.ClientSecretCredential')
    def test_http_logging_level_suppressed(
        self, mock_css, mock_client, mock_tm_client
    ):
        # Azure's HttpLoggingPolicy is very noisy at its default level,
        # INFO, so we ask it to log at DEBUG instead, for the credential's
        # own (token) requests, and for the dns and traffic manager
        # clients.
        provider = AzureProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            strict_supports=False,
        )

        _ = provider._client_credential
        self.assertEqual(DEBUG, mock_css.call_args.kwargs['http_logging_level'])

        provider.dns_client
        self.assertEqual(
            DEBUG, mock_client.call_args.kwargs['http_logging_level']
        )

        provider._tm_client
        self.assertEqual(
            DEBUG, mock_tm_client.call_args.kwargs['http_logging_level']
        )


class TestPrivateAzureDnsProvider(TestCase):
    @patch('octodns_azure.PrivateDnsManagementClient')
    @patch('octodns_azure.ClientSecretCredential')
    def _get_provider(self, mock_css, mock_client):
        '''Returns a mock AzureProvider object to use in testing.

        :param mock_spc: placeholder
        :type  mock_spc: str
        :param mock_client: placeholder
        :type  mock_client: str
        :param mock_tm_client: placeholder
        :type  mock_tm_client: str

        :type return: AzureProvider
        '''
        provider = AzurePrivateProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            strict_supports=False,
        )

        # Fetch the client to force it to load the creds
        provider.dns_client

        return provider

    def _get_dynamic_record(self, zone):
        return Record.new(
            zone,
            'foo',
            data={
                'type': 'CNAME',
                'ttl': 60,
                'value': 'default.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [
                                {'value': 'one.unit.tests.', 'weight': 1}
                            ],
                            'fallback': 'two',
                        },
                        'two': {
                            'values': [
                                {'value': 'two1.unit.tests.', 'weight': 3},
                                {'value': 'two2.unit.tests.', 'weight': 4},
                            ],
                            'fallback': 'three',
                        },
                        'three': {
                            'values': [
                                {'value': 'three.unit.tests.', 'weight': 1}
                            ]
                        },
                    },
                    'rules': [
                        {
                            'geos': ['AF', 'EU-DE', 'NA-US-CA', 'OC'],
                            'pool': 'one',
                        },
                        {'pool': 'two'},
                    ],
                },
                'octodns': {
                    'healthcheck': {
                        'path': '/_ping',
                        'port': 4443,
                        'protocol': 'HTTPS',
                    }
                },
            },
        )

    def _get_dynamic_package(self):
        '''Convenience function to setup a sample dynamic record.'''
        provider = self._get_provider()

        # setup zone with dynamic record
        zone = Zone(name='unit.tests.', sub_zones=[])
        record = self._get_dynamic_record(zone)
        zone.add_record(record)

        # return everything
        return provider, zone, record

    def test_process_desired_zone_empty_txt_values(self):
        zone = Zone('unit.tests.', [])
        zone.add_record(
            Record.new(
                zone, 'mixed', {'ttl': 60, 'type': 'TXT', 'values': ['', 'foo']}
            )
        )
        got = self._get_provider()._process_desired_zone(zone)
        self.assertEqual([['foo']], [r.values for r in got.records])

    def test_populate_records(self):
        provider = self._get_provider()

        rs = []
        recordSet = RecordSet(a_records=[ARecord(ipv4_address='1.1.1.1')])
        recordSet.name, recordSet.ttl, recordSet.type = 'a1', 0, 'A'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            a_records=[
                ARecord(ipv4_address='1.1.1.1'),
                ARecord(ipv4_address='2.2.2.2'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'a2', 1, 'A'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        aaaa1 = AaaaRecord(ipv6_address='1:1ec:1::1')
        recordSet = RecordSet(aaaa_records=[aaaa1])
        recordSet.name, recordSet.ttl, recordSet.type = 'aaaa1', 2, 'AAAA'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        aaaa2 = AaaaRecord(ipv6_address='1:1ec:1::2')
        recordSet = RecordSet(aaaa_records=[aaaa1, aaaa2])
        recordSet.name, recordSet.ttl, recordSet.type = 'aaaa2', 3, 'AAAA'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            caa_records=[
                CaaRecord(flags=0, tag='issue', value='caa1.unit.tests')
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'caa1', 4, 'CAA'
        rs.append(recordSet)
        recordSet = RecordSet(
            caa_records=[
                CaaRecord(flags=0, tag='issue', value='caa1.unit.tests'),
                CaaRecord(flags=0, tag='issue', value='caa2.unit.tests'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'caa2', 4, 'CAA'
        rs.append(recordSet)
        cname1 = CnameRecord(cname='cname.unit.test.')
        recordSet = RecordSet(cname_record=cname1)
        recordSet.name, recordSet.ttl, recordSet.type = 'cname1', 5, 'CNAME'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            mx_records=[MxRecord(preference=10, exchange='mx1.unit.test.')]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'mx1', 7, 'MX'
        rs.append(recordSet)
        recordSet = RecordSet(
            mx_records=[
                MxRecord(preference=10, exchange='mx1.unit.test.'),
                MxRecord(preference=11, exchange='mx2.unit.test.'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'mx2', 8, 'MX'
        rs.append(recordSet)
        recordSet = RecordSet(ns_records=[NsRecord(nsdname='ns1.unit.test.')])
        recordSet.name, recordSet.ttl, recordSet.type = 'ns1', 9, 'NS'
        rs.append(recordSet)
        recordSet = RecordSet(
            ns_records=[
                NsRecord(nsdname='ns1.unit.test.'),
                NsRecord(nsdname='ns2.unit.test.'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'ns2', 10, 'NS'
        rs.append(recordSet)
        ptr1 = PtrRecord(ptrdname='ptr1.unit.test.')
        recordSet = RecordSet(ptr_records=[ptr1])
        recordSet.name, recordSet.ttl, recordSet.type = 'ptr1', 11, 'PTR'
        rs.append(recordSet)
        recordSet = RecordSet(
            srv_records=[
                SrvRecord(priority=1, weight=2, port=3, target='1unit.tests.')
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = '_srv1._tcp', 13, 'SRV'
        rs.append(recordSet)
        recordSet = RecordSet(
            srv_records=[
                SrvRecord(priority=1, weight=2, port=3, target='1unit.tests.'),
                SrvRecord(priority=4, weight=5, port=6, target='2unit.tests.'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = '_srv2._tcp', 14, 'SRV'
        rs.append(recordSet)
        recordSet = RecordSet(txt_records=[TxtRecord(value='sample text1')])
        recordSet.name, recordSet.ttl, recordSet.type = 'txt1', 15, 'TXT'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(
            txt_records=[
                TxtRecord(value='sample text1'),
                TxtRecord(value='sample text2'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'txt2', 16, 'TXT'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)
        recordSet = RecordSet(soa_record=[SoaRecord()])
        recordSet.name, recordSet.ttl, recordSet.type = '', 17, 'SOA'
        rs.append(recordSet)
        long_txt = "v=spf1 ip4:10.10.0.0/24 ip4:10.10.1.0/24 ip4:10.10.2.0/24"
        long_txt += " ip4:10.10.3.0/24 ip4:10.10.4.0/24 ip4:10.10.5.0/24 "
        long_txt += " 10.6.0/24 ip4:10.10.7.0/24 ip4:10.10.8.0/24 "
        long_txt += " ip4:10.10.10.0/24 ip4:10.10.11.0/24 ip4:10.10.12.0/24"
        long_txt += " ip4:10.10.13.0/24 ip4:10.10.14.0/24 ip4:10.10.15.0/24"
        long_txt += " ip4:10.10.16.0/24 ip4:10.10.17.0/24 ip4:10.10.18.0/24"
        long_txt += " ip4:10.10.19.0/24 ip4:10.10.20.0/24  ~all"
        recordSet = RecordSet(
            txt_records=[
                TxtRecord(value='sample value1'),
                TxtRecord(value=long_txt),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'txt3', 18, 'TXT'
        recordSet.target_resource = SubResource()
        rs.append(recordSet)

        record_list = provider.dns_client.record_sets.list
        record_list.return_value = rs

        zone_list = provider.dns_client.private_zones.list_by_resource_group
        zone_list.return_value = [zone_private]

        exists = provider.populate(zone_private)

        self.assertEqual(len(zone_private.records), 17)
        self.assertTrue(exists)

    def test_azure_zones(self):
        provider = self._get_provider()

        zone_list = provider.dns_client.private_zones.list_by_resource_group
        zone_1 = AzurePrivateZone(location='global')
        # This is far from ideal but the
        # zone constructor doesn't let me set it on creation
        zone_1.name = "zone-1"
        zone_2 = AzurePrivateZone(location='global')
        # This is far from ideal but the
        # zone constructor doesn't let me set it on creation
        zone_2.name = "zone-2"
        zone_list.return_value = [zone_1, zone_2, zone_1]

        zones = provider._azure_zones
        self.assertTrue(zone_1.name in zones)
        self.assertTrue(zone_2.name in zones)

        # This should be returning two zones since two zones are the same
        self.assertEqual(len(provider._azure_zones), 2)

    @patch('octodns_azure.PrivateDnsManagementClient')
    @patch('octodns_azure.ClientSecretCredential')
    def test_http_logging_level_suppressed(self, mock_css, mock_client):
        # Azure's HttpLoggingPolicy is very noisy at its default level,
        # INFO, so we ask it to log at DEBUG instead, both for the
        # credential's own (token) requests and for the dns client's.
        provider = AzurePrivateProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            strict_supports=False,
        )

        _ = provider._client_credential
        self.assertEqual(DEBUG, mock_css.call_args.kwargs['http_logging_level'])

        provider.dns_client
        self.assertEqual(
            DEBUG, mock_client.call_args.kwargs['http_logging_level']
        )

    def test_bad_zone_response(self):
        provider = self._get_provider()

        _get = provider.dns_client.private_zones.get
        _get.side_effect = CloudError(Mock(status=404), 'Azure Error')
        self.assertEqual(provider._check_zone('unit.test', create=False), None)

    def test_simple_process_desired_zone(self):
        # simple records should not get changed by _process_desired_zone
        zone1 = Zone(zone_private.name, sub_zones=[])
        record1 = Record.new(
            zone1,
            'foo',
            data={'type': 'CNAME', 'ttl': 86400, 'value': 'one.unit.tests.'},
        )
        zone1.add_record(record1)
        zone2 = self._get_provider()._process_desired_zone(zone1.copy())
        record2 = list(zone2.records)[0]
        self.assertTrue(record1.data, record2.data)

    def test_apply(self):
        provider = self._get_provider()

        expected_n = len(octo_records)
        half = int(expected_n / 2)
        changes = [Create(r) for r in octo_records[:half]] + [
            Update(r, r) for r in octo_records[half:]
        ]
        deletes = [Delete(r) for r in octo_records]

        self.assertEqual(
            expected_n, provider.apply(Plan(None, zone_public, changes, True))
        )
        self.assertEqual(
            expected_n,
            provider.apply(Plan(zone_public, zone_public, deletes, True)),
        )

    def test_create_zone(self):
        provider = self._get_provider()

        changes = []
        for i in octo_records:
            changes.append(Create(i))
        desired = Zone('unit2.test.', [])

        err_msg = 'The Resource \'Microsoft.Network/dnszones/unit2.test\' '
        err_msg += 'under resource group \'mock_rg\' was not found.'
        _get = provider.dns_client.zones.get
        _get.side_effect = CloudError(Mock(status=404), err_msg)

        expected_n = len(octo_records)
        self.assertEqual(
            expected_n, provider.apply(Plan(None, desired, changes, True))
        )

    def test_check_zone_no_create(self):
        provider = self._get_provider()

        rs = []
        recordSet = RecordSet(a_records=[ARecord(ipv4_address='1.1.1.1')])
        recordSet.name, recordSet.ttl, recordSet.type = 'a1', 0, 'A'
        rs.append(recordSet)
        recordSet = RecordSet(
            a_records=[
                ARecord(ipv4_address='1.1.1.1'),
                ARecord(ipv4_address='2.2.2.2'),
            ]
        )
        recordSet.name, recordSet.ttl, recordSet.type = 'a2', 1, 'A'
        rs.append(recordSet)

        record_list = provider.dns_client.record_sets.list
        record_list.return_value = _DeferredResourceNotFoundPager()

        zone = Zone('unit3.test.', [])
        exists = provider.populate(zone)
        self.assertFalse(exists)

        self.assertEqual(len(zone.records), 0)


class TestAzureDnssec(TestCase):
    @patch('octodns_azure.TrafficManagerManagementClient')
    @patch('octodns_azure.DnsManagementClient')
    @patch('octodns_azure.ClientSecretCredential')
    def _get_provider(self, mock_css, mock_client, mock_tm_client, **kwargs):
        # separate mocks for the record client and the DNSSEC client so
        # tests can tell which one was used
        self.dns_client = Mock(name='dns_client')
        self.dnssec_client = Mock(name='dnssec_client')
        self.dns_client.zones.list_by_resource_group.return_value = []
        self.dnssec_client.record_sets.list_by_type.return_value = []
        mock_client.side_effect = [self.dns_client, self.dnssec_client]
        provider = AzureProvider(
            'mock_id',
            'mock_sub',
            'mock_rg',
            directory_id='mock_directory',
            client_id='mock_client',
            key='mock_key',
            strict_supports=False,
            **kwargs,
        )
        self.assertIs(self.dns_client, provider.dns_client)
        self.assertIs(self.dnssec_client, provider._dnssec_client)
        # while TrafficManagerManagementClient is patched, so it's a mock
        provider._tm_client.profiles.list_by_resource_group.return_value = []
        # cached
        self.assertIs(self.dnssec_client, provider._dnssec_client)
        self.mock_client = mock_client
        if not octodns_supports_dnssec:
            # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
            provider._dnssec_log_ds = Mock()
        return provider

    def _zone(self, enabled=True, exists=True, provider=None):
        if exists:
            provider._azure_zones.add('unit.tests')
        zone = Zone('unit.tests.', [])
        # set directly, released octoDNS core's Zone doesn't take dnssec
        zone.dnssec = {'enabled': enabled}
        return zone

    def _config(self, state='Succeeded', signing_keys=None):
        # the SDK model's fields are read-only, so build it the way the SDK
        # does, from the API's JSON
        properties = {'provisioningState': state}
        if signing_keys is not None:
            properties['signingKeys'] = signing_keys
        return preview_models.DnssecConfig.deserialize(
            {'name': 'default', 'properties': properties}
        )

    # 64 byte ECDSA P-256 shaped public keys, with the key tags and SHA-256
    # DS digests for unit.tests. computed independently from RFC 4034
    ZSK = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=='
    KSK = 'QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+fw=='
    KSK_DS_DIGEST = (
        'C229401671848CAD33AC10B66B09740873EED819A6F9B5DD165395F0F66342CC'
    )

    def _signed_config(self):
        # based on the 2023-07-01-preview GetDnssecConfig example
        return self._config(
            signing_keys=[
                {
                    'delegationSignerInfo': [],
                    'flags': 256,
                    'keyTag': 59408,
                    'publicKey': self.ZSK,
                    'securityAlgorithmType': 13,
                    'protocol': 3,
                },
                {
                    'delegationSignerInfo': [
                        {
                            'digestAlgorithmType': 2,
                            'digestValue': self.KSK_DS_DIGEST,
                            'record': f'61465 13 2 {self.KSK_DS_DIGEST}',
                        }
                    ],
                    'flags': 257,
                    'keyTag': 61465,
                    'publicKey': self.KSK,
                    'securityAlgorithmType': 13,
                    'protocol': 3,
                },
            ]
        )

    def _poller(self, result=None, done=True, status='Succeeded'):
        poller = Mock()
        poller.done.return_value = done
        poller.status.return_value = status
        poller.result.return_value = result
        return poller

    def _plan(self, zone, operations, state=None):
        plan = Plan(
            zone,
            zone,
            [],
            True,
            meta={
                'dnssec': {
                    'state': state or {'signing': False},
                    'enabled': True,
                    'operations': operations,
                }
            },
        )
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        if not hasattr(Plan, 'dnssec_meta'):
            # released core's Plan has no dnssec_meta, set what core's would
            # return so the apply tests run there too
            plan.dnssec_meta = {'dnssec': plan.meta['dnssec']}
        return plan

    def test_dnssec_state(self):
        provider = self._get_provider()
        get = self.dnssec_client.dnssec_configs.get

        # zone doesn't exist yet, no lookup
        zone = self._zone(exists=False, provider=provider)
        self.assertEqual({'signing': False}, provider._dnssec_state(zone))
        get.assert_not_called()

        zone = self._zone(provider=provider)

        # unsigned, Azure 404s
        get.side_effect = ResourceNotFoundError('DNSSEC is not enabled')
        self.assertEqual({'signing': False}, provider._dnssec_state(zone))
        get.assert_called_once_with('mock_rg', 'unit.tests')
        get.side_effect = None

        for provider_state, signing, in_progress in (
            ('Succeeded', True, False),
            ('Creating', False, True),
            ('Updating', True, True),
            ('Deleting', True, True),
            ('Failed', None, False),
            ('Canceled', None, False),
        ):
            get.return_value = self._config(provider_state)
            with self.assertLogs(provider.log, level='DEBUG') as logs:
                provider.log.debug('marker')
                self.assertEqual(
                    {
                        'signing': signing,
                        'in_progress': in_progress,
                        'provider_state': provider_state,
                    },
                    provider._dnssec_state(zone),
                )
            warnings = [o for o in logs.output if o.startswith('WARNING')]
            if signing is None:
                # warned about every time, core retries every sync
                self.assertEqual(1, len(warnings))
                self.assertIn(
                    f'DNSSEC configuration is {provider_state} at Azure, its '
                    'signing state is unknown. Each sync plans the configured '
                    'DNSSEC operation again',
                    warnings[0],
                )
            else:
                self.assertEqual([], warnings)
            # observed state doesn't depend on intent
            disabled = self._zone(enabled=False, provider=provider)
            self.assertEqual(
                provider._dnssec_state(zone), provider._dnssec_state(disabled)
            )

        # one we don't know is treated as in progress
        for provider_state in ('Migrating', None):
            get.return_value = self._config(provider_state)
            with self.assertLogs(provider.log, level='WARNING') as logs:
                self.assertEqual(
                    {
                        'signing': None,
                        'in_progress': True,
                        'provider_state': provider_state,
                    },
                    provider._dnssec_state(zone),
                )
            # only that, nothing is planned while it's held
            self.assertEqual(1, len(logs.output))
            self.assertIn(
                f'unrecognized DNSSEC provisioning state {provider_state}',
                logs.output[0],
            )

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_plan(self):
        provider = self._get_provider()
        provider._azure_zones.add('unit.tests')
        # no records
        self.dns_client.record_sets.list_by_dns_zone.return_value = []
        get = self.dnssec_client.dnssec_configs.get

        enable = Zone('unit.tests.', [], dnssec={'enabled': True})
        disable = Zone('unit.tests.', [], dnssec={'enabled': False})

        # unsigned
        get.side_effect = ResourceNotFoundError('DNSSEC is not enabled')
        plan = provider.plan(enable)
        self.assertEqual([], plan.changes)
        self.assertEqual(['enable'], plan.meta['dnssec']['operations'])
        self.assertFalse(plan.meta['dnssec']['state']['signing'])
        self.assertIsNone(provider.plan(disable))
        get.side_effect = None

        # signed
        get.return_value = self._signed_config()
        self.assertIsNone(provider.plan(enable))
        plan = provider.plan(disable)
        self.assertEqual(['stop_signing'], plan.meta['dnssec']['operations'])
        self.assertEqual(
            'Succeeded', plan.meta['dnssec']['state']['provider_state']
        )

        # an earlier operation failed, the configured one is planned again
        # and the plan shows what Azure reported
        get.return_value = self._config('Failed')
        plan = provider.plan(enable)
        self.assertEqual(['enable'], plan.meta['dnssec']['operations'])
        state = plan.meta['dnssec']['state']
        self.assertIsNone(state['signing'])
        self.assertEqual('Failed', state['provider_state'])
        plan = provider.plan(disable)
        self.assertEqual(['stop_signing'], plan.meta['dnssec']['operations'])

        # in progress, nothing planned
        for provider_state in ('Creating', 'Deleting'):
            get.return_value = self._config(provider_state)
            self.assertIsNone(provider.plan(enable))
            self.assertIsNone(provider.plan(disable))

        # not configured, no lookup
        get.reset_mock()
        self.assertIsNone(provider.plan(Zone('unit.tests.', [])))
        get.assert_not_called()

    def test_flags(self):
        self.assertTrue(AzureProvider.SUPPORTS_DNSSEC)
        # core's default, which released octoDNS core doesn't define yet
        self.assertFalse(
            getattr(AzureProvider, 'SUPPORTS_DNSSEC_MULTI_SIGNER', False)
        )
        # Azure private zones can't be signed
        self.assertFalse(
            getattr(AzurePrivateProvider, 'SUPPORTS_DNSSEC', False)
        )

    def test_dnssec_client(self):
        provider = self._get_provider()
        self.assertEqual(900, provider.dnssec_timeout)
        self.assertEqual(2, self.mock_client.call_count)
        record_kwargs = self.mock_client.call_args_list[0].kwargs
        dnssec_kwargs = self.mock_client.call_args_list[1].kwargs
        # the record client stays on the SDK's default API version
        self.assertNotIn('api_version', record_kwargs)
        self.assertEqual('2023-07-01-preview', dnssec_kwargs.pop('api_version'))
        # otherwise configured the same way
        self.assertEqual(record_kwargs, dnssec_kwargs)

        provider = self._get_provider(dnssec_timeout=42)
        self.assertEqual(42, provider.dnssec_timeout)
        # from YAML or env/ it may be a string
        provider = self._get_provider(dnssec_timeout='60')
        self.assertEqual(60, provider.dnssec_timeout)
        for bad in ('soon', None):
            with self.assertRaises(AzureException) as ctx:
                self._get_provider(dnssec_timeout=bad)
            self.assertIn('dnssec_timeout must be a number', str(ctx.exception))

    def test_dnssec_keys_hook(self):
        provider = self._get_provider()
        get = self.dnssec_client.dnssec_configs.get

        zone = self._zone(exists=False, provider=provider)
        self.assertEqual([], provider._dnssec_keys(zone))
        get.assert_not_called()

        zone = self._zone(provider=provider)
        get.side_effect = ResourceNotFoundError('DNSSEC is not enabled')
        self.assertEqual([], provider._dnssec_keys(zone))
        get.side_effect = None

        get.return_value = self._signed_config()
        self.assertEqual(
            [
                {
                    'dnskey': {
                        'flags': 256,
                        'protocol': 3,
                        'algorithm': 13,
                        'public_key': self.ZSK,
                    }
                },
                {
                    'dnskey': {
                        'flags': 257,
                        'protocol': 3,
                        'algorithm': 13,
                        'public_key': self.KSK,
                    },
                    'ds': [
                        {
                            'key_tag': 61465,
                            'algorithm': 13,
                            'digest_type': 2,
                            'digest': self.KSK_DS_DIGEST,
                        }
                    ],
                },
            ],
            provider._dnssec_keys(zone),
        )

        # DS info without a digest is left out, and so is ds when nothing's
        # left
        get.return_value = self._config(
            signing_keys=[
                {
                    'delegationSignerInfo': [{'digestAlgorithmType': 2}],
                    'flags': 257,
                    'keyTag': 61465,
                    'publicKey': self.KSK,
                    'securityAlgorithmType': 13,
                    'protocol': 3,
                }
            ]
        )
        self.assertEqual(
            [
                {
                    'dnskey': {
                        'flags': 257,
                        'protocol': 3,
                        'algorithm': 13,
                        'public_key': self.KSK,
                    }
                }
            ],
            provider._dnssec_keys(zone),
        )

        # signing in progress, Azure has no keys yet
        get.return_value = self._config('Creating', [])
        self.assertEqual([], provider._dnssec_keys(zone))
        get.return_value = self._config('Creating')
        self.assertEqual([], provider._dnssec_keys(zone))

        # no keys unless the zone is signing, whatever Azure lists
        signed = self._signed_config()
        for provider_state in (
            'Creating',
            'Failed',
            'Canceled',
            'Migrating',
            None,
        ):
            get.return_value = self._config(
                provider_state,
                signed.serialize(keep_readonly=True)['properties'][
                    'signingKeys'
                ],
            )
            self.assertEqual([], provider._dnssec_keys(zone))
        # still signing while it's being deleted or updated
        for provider_state in ('Deleting', 'Updating'):
            get.return_value = self._config(
                provider_state,
                signed.serialize(keep_readonly=True)['properties'][
                    'signingKeys'
                ],
            )
            self.assertEqual(2, len(provider._dnssec_keys(zone)))

        # a key without its public key yet is left out
        get.return_value = self._config(
            'Succeeded',
            [
                {'flags': 256, 'protocol': 3, 'securityAlgorithmType': 13},
                {
                    'flags': 257,
                    'protocol': 3,
                    'publicKey': '',
                    'securityAlgorithmType': 13,
                },
            ],
        )
        self.assertEqual([], provider._dnssec_keys(zone))

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_dnssec_keys(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        self.dnssec_client.dnssec_configs.get.return_value = (
            self._signed_config()
        )

        ksk, zsk = provider.dnssec_keys(zone)
        # core's key tags and DS match what Azure reports, core checked
        # Azure's DS against the DNSKEY
        self.assertEqual(61465, ksk['key_tag'])
        self.assertEqual(13, ksk['algorithm'])
        self.assertEqual('ksk', ksk['role'])
        self.assertIsNone(ksk['state'])
        self.assertEqual(
            [f'61465 13 2 {self.KSK_DS_DIGEST}'],
            [ds.to_rdata_text().upper() for ds in ksk['ds']],
        )
        self.assertEqual(59408, zsk['key_tag'])
        self.assertEqual(13, zsk['algorithm'])
        self.assertEqual('zsk', zsk['role'])
        self.assertEqual([], zsk['ds'])

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_dnssec_keys_ds_mismatch(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        config = self._signed_config()
        # Azure's DS for the KSK doesn't match its DNSKEY
        config.signing_keys[1].delegation_signer_info[0].digest_value = '0' * 64
        self.dnssec_client.dnssec_configs.get.return_value = config
        with self.assertRaises(ProviderException) as ctx:
            provider.dnssec_keys(zone)
        self.assertIn("doesn't match its dnskey", str(ctx.exception))

    def test_apply_enable(self):
        provider = self._get_provider(dnssec_timeout=42)
        provider._dnssec_log_ds = Mock()
        zone = self._zone(provider=provider)
        begin = self.dnssec_client.dnssec_configs.begin_create_or_update
        poller = self._poller()
        begin.return_value = poller

        with self.assertLogs(provider.log, level='INFO') as logs:
            self.assertEqual(0, provider.apply(self._plan(zone, ['enable'])))
        begin.assert_called_once_with('mock_rg', 'unit.tests')
        poller.wait.assert_called_once_with(42)
        poller.result.assert_called_once_with()
        self.dnssec_client.dnssec_configs.begin_delete.assert_not_called()
        self.assertIn(
            'enabling DNSSEC for unit.tests., waiting up to 42s',
            '\n'.join(logs.output),
        )
        provider._dnssec_log_ds.assert_called_once_with(zone)

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_apply_enable_logs_ds(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        begin = self.dnssec_client.dnssec_configs.begin_create_or_update
        begin.return_value = self._poller()
        get = self.dnssec_client.dnssec_configs.get
        get.return_value = self._signed_config()

        with self.assertLogs(provider.log, level='INFO') as logs:
            provider.apply(self._plan(zone, ['enable']))
        output = '\n'.join(logs.output).upper()
        self.assertIn(f'61465 13 2 {self.KSK_DS_DIGEST}', output)
        # only the KSK has a DS
        self.assertNotIn('59408 13 2', output)

        # retrieving the keys fails, the apply doesn't
        get.side_effect = HttpResponseError('boom')
        with self.assertLogs(provider.log, level='WARNING') as logs:
            provider.apply(self._plan(zone, ['enable']))
        self.assertIn('DS records not logged', logs.output[0])

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_apply_enable_timeout_ds_not_ready(self):
        provider = self._get_provider(dnssec_timeout=5)
        zone = self._zone(provider=provider)
        dnssec_configs = self.dnssec_client.dnssec_configs
        dnssec_configs.begin_create_or_update.return_value = self._poller(
            done=False, status='InProgress'
        )
        # Azure is still creating the keys
        dnssec_configs.get.return_value = self._config('Creating', [])

        with self.assertLogs(provider.log, level='INFO') as logs:
            provider.apply(self._plan(zone, ['enable']))
        output = '\n'.join(logs.output)
        self.assertIn('still waiting for Azure to enable DNSSEC', output)
        self.assertIn('not ready to publish at the parent', output)
        self.assertIn('octodns-dnssec', output)
        self.assertNotIn(' 13 2 ', output)

    def test_apply_enable_new_zone(self):
        provider = self._get_provider()
        zone = self._zone(exists=False, provider=provider)
        self.dns_client.zones.create_or_update.return_value = Mock(
            name_servers=['ns1.azure.']
        )
        begin = self.dnssec_client.dnssec_configs.begin_create_or_update
        begin.return_value = self._poller()
        self.dnssec_client.dnssec_configs.get.return_value = (
            self._signed_config()
        )

        order = Mock()
        order.attach_mock(self.dns_client.zones.create_or_update, 'create')
        order.attach_mock(begin, 'sign')
        provider.apply(self._plan(zone, ['enable']))
        # zone created before it's signed
        self.assertEqual(
            ['create', 'sign'], [c[0] for c in order.mock_calls[:2]]
        )

    def test_apply_stop_signing(self):
        provider = self._get_provider()
        zone = self._zone(enabled=False, provider=provider)
        begin = self.dnssec_client.dnssec_configs.begin_delete
        begin.return_value = self._poller()

        with self.assertLogs(provider.log, level='INFO') as logs:
            provider.apply(self._plan(zone, ['stop_signing']))
        begin.assert_called_once_with('mock_rg', 'unit.tests')
        dnssec_configs = self.dnssec_client.dnssec_configs
        dnssec_configs.begin_create_or_update.assert_not_called()
        self.assertIn('unit.tests. is no longer signed', logs.output[-1])

    def test_apply_operations_in_order(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        dnssec_configs = self.dnssec_client.dnssec_configs
        dnssec_configs.begin_create_or_update.return_value = self._poller()
        dnssec_configs.begin_delete.return_value = self._poller()
        dnssec_configs.get.return_value = self._signed_config()

        provider.apply(self._plan(zone, ['stop_signing', 'enable']))
        self.assertEqual(
            ['begin_delete', 'begin_create_or_update'],
            [
                c[0]
                for c in dnssec_configs.mock_calls
                if c[0] in ('begin_delete', 'begin_create_or_update')
            ],
        )

    # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_plan_and_apply_core_operations(self):
        provider = self._get_provider()
        provider._azure_zones.add('unit.tests')
        self.dns_client.record_sets.list_by_dns_zone.return_value = []
        dnssec_configs = self.dnssec_client.dnssec_configs
        dnssec_configs.begin_create_or_update.return_value = self._poller()
        dnssec_configs.begin_delete.return_value = self._poller()

        for enabled, state, begin in (
            (True, None, dnssec_configs.begin_create_or_update),
            (False, self._signed_config(), dnssec_configs.begin_delete),
        ):
            if state is None:
                dnssec_configs.get.side_effect = ResourceNotFoundError(
                    'DNSSEC is not enabled'
                )
            else:
                dnssec_configs.get.side_effect = None
                dnssec_configs.get.return_value = state
            desired = Zone('unit.tests.', [], dnssec={'enabled': enabled})
            plan = provider.plan(desired)
            # core plans DnssecOperation members, not plain strings
            (operation,) = plan.meta['dnssec']['operations']
            self.assertIsNot(str, type(operation))

            # the ownership and meta processors keep only core's DNSSEC meta
            # when they rebuild a plan
            narrowed = Plan(
                plan.existing,
                plan.desired,
                plan.changes,
                plan.exists,
                meta=plan.dnssec_meta,
            )
            dnssec_configs.get.side_effect = None
            dnssec_configs.get.return_value = self._signed_config()
            provider.apply(narrowed)
            begin.assert_called_once_with('mock_rg', 'unit.tests')

    def test_apply_unsupported_operation(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        with self.assertRaises(AzureException) as ctx:
            provider.apply(self._plan(zone, ['withdraw_ds']))
        self.assertEqual(
            'unit.tests.: unsupported DNSSEC operation withdraw_ds',
            str(ctx.exception),
        )

    def test_apply_timeout(self):
        provider = self._get_provider(dnssec_timeout=5)
        zone = self._zone(provider=provider)
        poller = self._poller(done=False, status='InProgress')
        dnssec_configs = self.dnssec_client.dnssec_configs
        dnssec_configs.begin_create_or_update.return_value = poller
        dnssec_configs.begin_delete.return_value = poller
        # Azure is still creating the keys
        dnssec_configs.get.return_value = self._config('Creating')

        # warns and carries on
        with self.assertLogs(provider.log, level='WARNING') as logs:
            provider.apply(self._plan(zone, ['enable']))
        self.assertIn(
            'still waiting for Azure to enable DNSSEC after 5s, status '
            'InProgress',
            logs.output[0],
        )
        poller.result.assert_not_called()

        with self.assertLogs(provider.log, level='WARNING') as logs:
            provider.apply(self._plan(zone, ['stop_signing']))
        self.assertIn('to disable DNSSEC after 5s', logs.output[0])
        self.assertNotIn('no longer signed', '\n'.join(logs.output))

    def test_apply_failed(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        poller = self._poller()
        poller.result.side_effect = HttpResponseError('signing failed')
        dnssec_configs = self.dnssec_client.dnssec_configs
        dnssec_configs.begin_create_or_update.return_value = poller
        with self.assertRaises(HttpResponseError):
            provider.apply(self._plan(zone, ['enable']))

    def test_apply_no_dnssec(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        record = Record.new(
            zone, 'a', {'type': 'A', 'ttl': 60, 'value': '1.2.3.4'}
        )
        dnssec_configs = self.dnssec_client.dnssec_configs

        # no DNSSEC meta
        provider.apply(Plan(zone, zone, [Create(record)], True))
        self.assertEqual(
            1, self.dns_client.record_sets.create_or_update.call_count
        )

        # DNSSEC operations in the meta of a zone that doesn't configure
        # dnssec.enabled are ignored, Plan.dnssec_meta is None for it
        unconfigured = Zone('unit.tests.', [])
        unconfigured.dnssec = {}
        plan = Plan(
            unconfigured,
            unconfigured,
            [],
            True,
            meta={
                'dnssec': {
                    'state': {'signing': False},
                    'enabled': None,
                    'operations': ['enable'],
                }
            },
        )
        provider.apply(plan)

        # octoDNS before 1.11, Plan has no meta at all
        plan = Mock(spec=['existing', 'desired', 'changes', 'exists'])
        plan.desired = zone
        plan.changes = [Create(record)]
        provider._apply(plan)
        self.assertEqual(
            2, self.dns_client.record_sets.create_or_update.call_count
        )

        dnssec_configs.begin_create_or_update.assert_not_called()
        dnssec_configs.begin_delete.assert_not_called()

    def _ds_record_set(self, name, values, ttl=3600):
        return preview_models.RecordSet.deserialize(
            {
                'name': name,
                'type': 'Microsoft.Network/dnszones/DS',
                'properties': {
                    'TTL': ttl,
                    'DSRecords': [
                        {
                            'keyTag': key_tag,
                            'algorithm': algorithm,
                            'digest': {
                                'algorithmType': digest_type,
                                'value': digest,
                            },
                        }
                        for key_tag, algorithm, digest_type, digest in values
                    ],
                },
            }
        )

    def _ds_record(self, zone, values=None):
        values = values or [(61465, 13, 2, self.KSK_DS_DIGEST)]
        return Record.new(
            zone,
            'sub',
            {
                'type': 'DS',
                'ttl': 3600,
                'values': [
                    {
                        'key_tag': key_tag,
                        'algorithm': algorithm,
                        'digest_type': digest_type,
                        'digest': digest,
                    }
                    for key_tag, algorithm, digest_type, digest in values
                ],
            },
        )

    def test_ds_supports(self):
        self.assertIn('DS', AzureProvider.SUPPORTS)
        # Azure private zones don't have DS record sets
        self.assertNotIn('DS', AzurePrivateProvider.SUPPORTS)

    def test_ds_populate(self):
        provider = self._get_provider()
        a = RecordSet(
            name='a', ttl=60, a_records=[ARecord(ipv4_address='1.2.3.4')]
        )
        # name and type are read-only in the SDK model
        a.name = 'a'
        a.type = 'Microsoft.Network/dnszones/A'
        # in case the default API version ever lists a DS record set, it's
        # ignored there and read from the preview client
        stray = RecordSet(name='sub', ttl=60)
        stray.name = 'sub'
        stray.type = 'Microsoft.Network/dnszones/DS'
        self.dns_client.record_sets.list_by_dns_zone.return_value = [a, stray]
        list_by_type = self.dnssec_client.record_sets.list_by_type
        list_by_type.return_value = [
            self._ds_record_set(
                'sub',
                [(61465, 13, 2, self.KSK_DS_DIGEST), (61465, 13, 4, 'AB' * 48)],
            )
        ]

        zone = Zone('unit.tests.', [])
        self.assertTrue(provider.populate(zone))
        list_by_type.assert_called_once_with('mock_rg', 'unit.tests', 'DS', 100)
        records = {(r.name, r._type): r for r in zone.records}
        self.assertEqual({('a', 'A'), ('sub', 'DS')}, set(records))
        ds = records[('sub', 'DS')]
        self.assertEqual(3600, ds.ttl)
        self.assertEqual(
            [
                (61465, 13, 2, self.KSK_DS_DIGEST.lower()),
                (61465, 13, 4, 'ab' * 48),
            ],
            [
                (v.key_tag, v.algorithm, v.digest_type, v.digest)
                for v in ds.values
            ],
        )

        # the same record from config has no changes against it, even
        # though Azure's digest is upper case
        desired = Zone('unit.tests.', [])
        desired.add_record(
            self._ds_record(
                desired,
                [(61465, 13, 2, self.KSK_DS_DIGEST), (61465, 13, 4, 'AB' * 48)],
            )
        )
        self.assertEqual([], ds.changes(desired.records.pop(), provider) or [])

    def test_ds_populate_missing_zone(self):
        provider = self._get_provider()
        self.dns_client.record_sets.list_by_dns_zone.return_value = []
        self.dnssec_client.record_sets.list_by_type.side_effect = (
            ResourceNotFoundError('zone not found')
        )
        self.assertFalse(provider.populate(Zone('unit.tests.', [])))

    def test_ds_apply(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        record = self._ds_record(zone)
        dnssec_record_sets = self.dnssec_client.record_sets

        provider.apply(Plan(zone, zone, [Create(record)], True))
        dnssec_record_sets.create_or_update.assert_called_once()
        kwargs = dnssec_record_sets.create_or_update.call_args.kwargs
        self.assertEqual('sub', kwargs['relative_record_set_name'])
        self.assertEqual('DS', kwargs['record_type'])
        params = kwargs['parameters']
        self.assertEqual(3600, params['ttl'])
        (value,) = params['ds_records']
        self.assertIsInstance(value, preview_models.DsRecord)
        self.assertEqual(61465, value.key_tag)
        self.assertEqual(13, value.algorithm)
        self.assertEqual(2, value.digest.algorithm_type)
        self.assertEqual(self.KSK_DS_DIGEST.lower(), value.digest.value)

        # update
        dnssec_record_sets.reset_mock()
        new = self._ds_record(zone, [(61465, 13, 4, 'cd' * 48)])
        provider.apply(Plan(zone, zone, [Update(record, new)], True))
        kwargs = dnssec_record_sets.create_or_update.call_args.kwargs
        (value,) = kwargs['parameters']['ds_records']
        self.assertEqual(4, value.digest.algorithm_type)

        # delete
        dnssec_record_sets.reset_mock()
        provider.apply(Plan(zone, zone, [Delete(record)], True))
        dnssec_record_sets.delete.assert_called_once_with(
            'mock_rg', 'unit.tests', 'sub', 'DS'
        )

        # none of it went through the default API version
        self.dns_client.record_sets.create_or_update.assert_not_called()
        self.dns_client.record_sets.delete.assert_not_called()

    def test_ds_apply_order(self):
        provider = self._get_provider()
        zone = self._zone(provider=provider)
        ds = self._ds_record(zone)
        ns = Record.new(
            zone,
            'sub',
            {'type': 'NS', 'ttl': 3600, 'value': 'ns1.child.example.com.'},
        )
        order = Mock()
        order.attach_mock(self.dns_client.record_sets, 'default')
        order.attach_mock(self.dnssec_client.record_sets, 'preview')

        def calls():
            return [
                c[0]
                for c in order.mock_calls
                if c[0].split('.')[-1] in ('create_or_update', 'delete')
            ]

        # a new delegation, the plan orders DS before NS but its NS goes
        # first
        provider.apply(Plan(zone, zone, [Create(ds), Create(ns)], True))
        self.assertEqual(
            ['default.create_or_update', 'preview.create_or_update'], calls()
        )

        # removing it, the DS goes first
        order.reset_mock()
        provider.apply(Plan(zone, zone, [Delete(ns), Delete(ds)], True))
        self.assertEqual(['preview.delete', 'default.delete'], calls())

    def test_ds_params_single_value(self):
        zone = Zone('unit.tests.', [])
        record = self._ds_record(zone)
        # a single value comes as value, several as values
        self.assertIn('value', record.data)
        ar = _AzureRecord('mock_rg', record)
        params = ar._params_for_DS(
            {'values': [record.data['value']]},
            'ds_records',
            preview_models.DsRecord,
        )
        self.assertEqual(ar.params['ds_records'], params['ds_records'])
